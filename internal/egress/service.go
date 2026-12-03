package egress

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

type serviceRuleFile struct {
	Name          string                `toml:"name"`
	Hosts         []string              `toml:"hosts"`
	Methods       []string              `toml:"methods"`
	Entries       []classEntry          `toml:"entries"`
	Denies        []serviceEndpointSpec `toml:"denies"`
	MintDenies    []serviceEndpointSpec `toml:"mint_denies"`
	GraphQLDenies []graphqlDenySpec     `toml:"graphql_denies"`
}

type serviceEndpointSpec struct {
	Method string `toml:"method"`
	Path   string `toml:"path"`
	Reason string `toml:"reason"`
	Source string `toml:"source"`
}

type graphqlDenySpec struct {
	Mutation string `toml:"mutation"`
	Mode     string `toml:"mode"`
	Reason   string `toml:"reason"`
	Source   string `toml:"source"`
}

type serviceEndpointRule struct {
	method string
	path   string
	reason string
	source string
	isMint bool
}

type compiledService struct {
	name          string
	hosts         []rule
	methods       map[string]bool
	denies        []serviceEndpointRule
	graphqlDenies map[string]graphqlRule
}

type pushGrant struct {
	host      string
	repoPath  string
	canonical string
}

var (
	loadServicesOnce sync.Once
	loadedServices   []compiledService
	errLoadServices  error
)

var embeddedServiceFiles = []string{
	"rules/github.toml",
	"rules/npm.toml",
	"rules/pypi.toml",
	"rules/crates.toml",
	"rules/goproxy.toml",
}

func builtinServices() ([]compiledService, error) {
	loadServicesOnce.Do(func() {
		out := make([]compiledService, 0, len(embeddedServiceFiles))
		for _, file := range embeddedServiceFiles {
			svc, err := loadServiceFile(file)
			if err != nil {
				errLoadServices = err
				return
			}
			out = append(out, svc)
		}
		loadedServices = out
	})
	return loadedServices, errLoadServices
}

func loadServiceFile(name string) (compiledService, error) {
	raw, err := rulesFS.ReadFile(name)
	if err != nil {
		return compiledService{}, fmt.Errorf("egress: read embedded %s: %w", name, err)
	}
	var sf serviceRuleFile
	if err := toml.Unmarshal(raw, &sf); err != nil {
		return compiledService{}, fmt.Errorf("egress: decode embedded %s: %w", name, err)
	}
	hostInputs := append([]string(nil), sf.Hosts...)
	for _, e := range sf.Entries {
		if e.Host != "" && !slices.Contains(hostInputs, e.Host) {
			hostInputs = append(hostInputs, e.Host)
		}
	}
	hosts := make([]rule, 0, len(hostInputs))
	for _, h := range hostInputs {
		r, rerr := parseRule(h, true)
		if rerr != nil {
			return compiledService{}, fmt.Errorf("egress: %s host %q: %w", name, h, rerr)
		}
		hosts = append(hosts, r)
	}
	methods := make(map[string]bool, len(sf.Methods))
	for _, m := range sf.Methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m != "" {
			methods[m] = true
		}
	}
	denies := make([]serviceEndpointRule, 0, len(sf.Denies)+len(sf.MintDenies))
	for _, d := range sf.Denies {
		if d.Source == "" {
			return compiledService{}, fmt.Errorf("egress: %s deny %s %s missing source", name, d.Method, d.Path)
		}
		if err := validatePathPattern(d.Path); err != nil {
			return compiledService{}, fmt.Errorf("egress: %s deny %s %s: %w", name, d.Method, d.Path, err)
		}
		denies = append(denies, serviceEndpointRule{
			method: strings.ToUpper(strings.TrimSpace(d.Method)),
			path:   d.Path,
			reason: d.Reason,
			source: d.Source,
		})
	}
	for _, d := range sf.MintDenies {
		if d.Source == "" {
			return compiledService{}, fmt.Errorf("egress: %s mint_deny %s %s missing source", name, d.Method, d.Path)
		}
		if err := validatePathPattern(d.Path); err != nil {
			return compiledService{}, fmt.Errorf("egress: %s mint_deny %s %s: %w", name, d.Method, d.Path, err)
		}
		denies = append(denies, serviceEndpointRule{
			method: strings.ToUpper(strings.TrimSpace(d.Method)),
			path:   d.Path,
			reason: d.Reason,
			source: d.Source,
			isMint: true,
		})
	}
	gql := make(map[string]graphqlRule, len(sf.GraphQLDenies))
	for _, gd := range sf.GraphQLDenies {
		if gd.Source == "" {
			return compiledService{}, fmt.Errorf("egress: %s graphql_deny %s missing source", name, gd.Mutation)
		}
		gql[gd.Mutation] = graphqlRule{
			mutation: gd.Mutation,
			mode:     gd.Mode,
			reason:   gd.Reason,
			source:   gd.Source,
		}
	}
	return compiledService{
		name:          sf.Name,
		hosts:         hosts,
		methods:       methods,
		denies:        denies,
		graphqlDenies: gql,
	}, nil
}

func compilePushGrants(raw []string) ([]pushGrant, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]pushGrant, 0, len(raw))
	for _, item := range raw {
		host, repoPath, canon, err := api.NormalizePushRepo(item)
		if err != nil {
			return nil, fmt.Errorf("push grant %q: %w", item, err)
		}
		out = append(out, pushGrant{host: host, repoPath: repoPath, canonical: canon})
	}
	return out, nil
}

func (s *policySnapshot) matchService(host string) (compiledService, bool) {
	for _, svc := range s.services {
		if matchHostAny(svc.hosts, host) {
			return svc, true
		}
	}
	return compiledService{}, false
}

func (s *policySnapshot) isPushHost(host string) bool {
	if host == "github.com" || host == "gitlab.com" {
		return true
	}
	return s.hasPushHostGrant(host)
}

func (s *policySnapshot) matchPushHost(host string) (pushGrant, bool) {
	for _, pg := range s.pushGrants {
		if pg.host == host {
			return pg, true
		}
	}
	return pushGrant{}, false
}

func (s *policySnapshot) hasPushHostGrant(host string) bool {
	_, ok := s.matchPushHost(host)
	return ok
}

func (s *policySnapshot) hasPushGrant(host, repoPath string) bool {
	for _, pg := range s.pushGrants {
		if pg.host == host && strings.EqualFold(pg.repoPath, repoPath) {
			return true
		}
	}
	return false
}

func (s *policySnapshot) matchPushHTTPRequest(host string, port int, method, canonPath string) (pushGrant, bool) {
	if port != 443 || len(s.pushGrants) == 0 {
		return pushGrant{}, false
	}
	var (
		repoPath string
		ok       bool
	)
	switch method {
	case "GET":
		repoPath, ok = ExtractGitInfoRefsRepo(canonPath)
	case "POST":
		repoPath, ok = ExtractGitReceivePackRepo(canonPath)
	default:
		return pushGrant{}, false
	}
	if !ok {
		return pushGrant{}, false
	}
	for _, pg := range s.pushGrants {
		if pg.host == host && strings.EqualFold(pg.repoPath, repoPath) {
			return pg, true
		}
	}
	return pushGrant{}, false
}

// SessionBranchPrefix returns the session's branch prefix "<brand>/<id>/" or ""
// when no session ID is set.
func (e *Engine) SessionBranchPrefix() string {
	return sessionBranchPrefixFor(e.snap.Load().sessionID)
}

// SessionRefPrefix returns the session's full Git ref prefix
// "refs/heads/<brand>/<id>/" or "" when no session ID is set.
func (e *Engine) SessionRefPrefix() string {
	bp := e.SessionBranchPrefix()
	if bp == "" {
		return ""
	}
	return "refs/heads/" + bp
}

// AllowPush adds a live push door grant for one repository ("host/owner/repo")
// atomically, refusing repositories on locked hosts.
func (e *Engine) AllowPush(rawRepo string) error {
	host, repoPath, canon, err := api.NormalizePushRepo(rawRepo)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()
	if r, locked := matchWholeHostRule(cur.locks, host, 443); locked {
		return fmt.Errorf("egress: %w: %q is locked by %q. Try: remove the lock from config before allowing pushes", ErrPolicyLocked, canon, r.Raw)
	}
	for _, existing := range cur.pushGrants {
		if strings.EqualFold(existing.canonical, canon) {
			return nil
		}
	}
	next := *cur
	next.pushGrants = append(append([]pushGrant(nil), cur.pushGrants...), pushGrant{
		host: host, repoPath: repoPath, canonical: canon,
	})
	e.snap.Store(&next)
	return nil
}

// DenyPush removes any active push grant for rawRepo.
func (e *Engine) DenyPush(rawRepo string) error {
	_, _, canon, err := api.NormalizePushRepo(rawRepo)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()
	filtered := make([]pushGrant, 0, len(cur.pushGrants))
	for _, pg := range cur.pushGrants {
		if !strings.EqualFold(pg.canonical, canon) {
			filtered = append(filtered, pg)
		}
	}
	next := *cur
	next.pushGrants = filtered
	e.snap.Store(&next)
	return nil
}

// IsPushAllowed reports whether host/repoPath has an active push door grant.
func (e *Engine) IsPushAllowed(rawHost, repoPath string) bool {
	host, err := normalizeHost(rawHost)
	if err != nil {
		return false
	}
	return e.snap.Load().hasPushGrant(host, repoPath)
}

// RegisterBoundHosts records hosts that carry bound secrets so ShouldIntercept
// terminates TLS for them (unless splice-only or gateway-only) and response
// scanning runs on them.
func (e *Engine) RegisterBoundHosts(hosts []string) {
	if len(hosts) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()
	next := *cur
	copied := make(map[string]struct{}, len(cur.boundHosts)+len(hosts))
	for h := range cur.boundHosts {
		copied[h] = struct{}{}
	}
	for _, raw := range hosts {
		if h, err := normalizeHost(raw); err == nil {
			copied[h] = struct{}{}
		}
	}
	next.boundHosts = copied
	e.snap.Store(&next)
}

// ServiceDecision describes the outcome of evaluating service-level rules on an
// HTTP request (and decoded body when NeedsServiceBody is true).
type ServiceDecision struct {
	Allowed         bool
	Rule            string
	Why             string
	SkipUploadLimit bool // true for allowed pushes to granted push remotes (spec 7.2)
	snap            *policySnapshot
}

// CheckServiceRequest evaluates service rules (GitHub REST/GraphQL,
// git-receive-pack push door, registry/token-minting endpoints) after base host
// policy allowed the host. An explicit scoped allow/grant rule matching
// (host, port, method, canonPath) deliberately lifts a static service deny.
func (e *Engine) CheckServiceRequest(host string, port int, method, canonPath string, body []byte) ServiceDecision {
	normHost, err := normalizeHost(host)
	if err != nil {
		return ServiceDecision{Allowed: false, Rule: "invalid", Why: err.Error()}
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	s := e.snap.Load()

	// 1. Git over HTTPS push door (*/git-receive-pack) on any host.
	if m == "POST" {
		if repoPath, isPush := ExtractGitReceivePackRepo(canonPath); isPush {
			return e.checkGitReceivePack(s, normHost, repoPath, body)
		}
	}

	svc, hasSvc := s.matchService(normHost)
	if !hasSvc {
		return ServiceDecision{Allowed: true}
	}

	// Explicit scoped allow, grant, or agent egress rule matching method+path
	// lifts static service denies consistently with DecideHTTP.
	if _, lifted := matchScopedHTTPRule(s.allows, normHost, port, m, canonPath); lifted {
		return ServiceDecision{Allowed: true}
	}
	if _, lifted := matchScopedHTTPRuleAt(s.grants, normHost, port, m, canonPath, e.now()); lifted {
		return ServiceDecision{Allowed: true}
	}
	if _, lifted := matchScopedHTTPRule(s.agentRules, normHost, port, m, canonPath); lifted {
		return ServiceDecision{Allowed: true}
	}

	// 2. Check explicit service denies and token-minting endpoint denies.
	for _, d := range svc.denies {
		if (d.method == "" || d.method == m) && matchPathPattern(d.path, canonPath) {
			ruleName := "service:" + svc.name
			if d.isMint {
				ruleName = "service:mint"
			}
			return ServiceDecision{
				Allowed: false,
				Rule:    ruleName,
				Why:     e.denyMethodHint(normHost, port, m, canonPath, d.reason),
			}
		}
	}

	// 3. Service-level method allowlist (registries: GET/HEAD only).
	if len(svc.methods) > 0 && !svc.methods[m] {
		return ServiceDecision{
			Allowed: false,
			Rule:    "service:" + svc.name,
			Why:     e.denyClassHint(normHost, port, m, canonPath, "registry"),
		}
	}

	// 4. GitHub-specific body & ref-prefix rules on api.github.com.
	if svc.name == "github" && normHost == "api.github.com" {
		return e.checkGitHubAPI(s, svc, normHost, port, m, canonPath, body)
	}

	return ServiceDecision{Allowed: true}
}

func (e *Engine) checkGitReceivePack(s *policySnapshot, host, repoPath string, body []byte) ServiceDecision {
	canonRepo := host + "/" + repoPath
	if !s.hasPushGrant(host, repoPath) {
		sess := s.session
		hint := fmt.Sprintf("%s policy allow push %s", brand.Name, api.ShellQuote(canonRepo))
		if sess != "" {
			hint = fmt.Sprintf("%s policy allow push %s --in %s", brand.Name, api.ShellQuote(canonRepo), api.ShellQuote(sess))
		}
		return ServiceDecision{
			Allowed: false,
			Rule:    "push_door",
			Why:     fmt.Sprintf("%s: pushing to %s is not allowed without a push grant. Try: %s", brand.Name, canonRepo, hint),
		}
	}
	cmds, err := ParseReceivePackCommands(bytes.NewReader(body))
	if err != nil {
		return ServiceDecision{
			Allowed: false,
			Rule:    "service:receive_pack",
			Why:     fmt.Sprintf("%s: git push to %s refused (%s). Try: push a branch under %s", brand.Name, canonRepo, err.Error(), e.SessionRefPrefix()),
		}
	}
	if err := ValidateReceivePackCommands(cmds, e.SessionRefPrefix()); err != nil {
		return ServiceDecision{
			Allowed: false,
			Rule:    "service:receive_pack",
			Why:     fmt.Sprintf("%s: git push to %s refused (%s). Try: push a branch under %s", brand.Name, canonRepo, err.Error(), e.SessionRefPrefix()),
		}
	}
	return ServiceDecision{Allowed: true, SkipUploadLimit: true}
}

func (e *Engine) needsServiceBodyForDecision(dec Decision, host, method, canonPath string) bool {
	if dec.serviceChecked {
		return false
	}
	if dec.scopedOnce {
		if _, isPush := ExtractGitReceivePackRepo(canonPath); !strings.EqualFold(method, "POST") || !isPush {
			return false
		}
	}
	return e.NeedsServiceBody(host, method, canonPath)
}

func (e *Engine) checkServiceForDecision(dec Decision, host string, port int, method, canonPath string, body []byte) ServiceDecision {
	if dec.serviceChecked {
		return ServiceDecision{Allowed: true}
	}
	if dec.scopedOnce {
		if _, isPush := ExtractGitReceivePackRepo(canonPath); !strings.EqualFold(method, "POST") || !isPush {
			return ServiceDecision{Allowed: true}
		}
	}
	sdec := e.CheckServiceRequest(host, port, method, canonPath, body)
	if !sdec.Allowed {
		if _, isPush := ExtractGitReceivePackRepo(canonPath); !strings.EqualFold(method, "POST") || !isPush {
			if raw, snap, ok := e.consumeScopedOnceHTTP(host, port, method, canonPath); ok {
				return ServiceDecision{Allowed: true, Rule: "once:" + raw, snap: snap}
			}
		}
	}
	return sdec
}
