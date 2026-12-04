package egress

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

type spliceFile struct {
	Entries []spliceEntry `toml:"entries"`
}

type spliceEntry struct {
	Host   string `toml:"host"`
	Reason string `toml:"reason"`
	Source string `toml:"source"`
}

type classFile struct {
	Name    string       `toml:"name"`
	Methods []string     `toml:"methods"`
	Entries []classEntry `toml:"entries"`
}

type classEntry struct {
	Host   string `toml:"host"`
	Source string `toml:"source"`
}

type hostClass struct {
	name    string
	methods map[string]bool
	hosts   []rule
}

type builtinRuleSets struct {
	spliceOnly []rule
	classes    []hostClass
}

var (
	loadRuleSetsOnce sync.Once
	loadedRuleSets   builtinRuleSets
	errLoadRuleSets  error
)

func builtinRules() (builtinRuleSets, error) {
	loadRuleSetsOnce.Do(func() {
		var out builtinRuleSets
		spliceRules, err := loadSpliceFile("rules/splice.toml")
		if err != nil {
			errLoadRuleSets = err
			return
		}
		out.spliceOnly = spliceRules

		for _, file := range []string{"rules/registries.toml", "rules/object_stores.toml", "rules/code_hosts.toml"} {
			cls, err := loadClassFile(file)
			if err != nil {
				errLoadRuleSets = err
				return
			}
			out.classes = append(out.classes, cls)
		}
		loadedRuleSets = out
	})
	return loadedRuleSets, errLoadRuleSets
}

func loadSpliceFile(name string) ([]rule, error) {
	raw, err := rulesFS.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("egress: read embedded %s: %w", name, err)
	}
	var sf spliceFile
	if err := toml.Unmarshal(raw, &sf); err != nil {
		return nil, fmt.Errorf("egress: decode embedded %s: %w", name, err)
	}
	out := make([]rule, 0, len(sf.Entries))
	for _, e := range sf.Entries {
		// Splice-only entries may name shared suffixes (such as *.mtls.googleapis.com)
		// and match any port.
		r, err := parseRule(e.Host, true)
		if err != nil {
			return nil, fmt.Errorf("egress: %s entry %q: %w", name, e.Host, err)
		}
		out = append(out, r)
	}
	return out, nil
}

func loadClassFile(name string) (hostClass, error) {
	raw, err := rulesFS.ReadFile(name)
	if err != nil {
		return hostClass{}, fmt.Errorf("egress: read embedded %s: %w", name, err)
	}
	var cf classFile
	if err := toml.Unmarshal(raw, &cf); err != nil {
		return hostClass{}, fmt.Errorf("egress: decode embedded %s: %w", name, err)
	}
	methods := make(map[string]bool, len(cf.Methods))
	for _, m := range cf.Methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m != "" {
			methods[m] = true
		}
	}
	hosts := make([]rule, 0, len(cf.Entries))
	for _, e := range cf.Entries {
		// Class entries may name shared suffixes such as *.s3.amazonaws.com and
		// apply regardless of port so a non-443 port cannot bypass read-only rules.
		r, err := parseRule(e.Host, true)
		if err != nil {
			return hostClass{}, fmt.Errorf("egress: %s entry %q: %w", name, e.Host, err)
		}
		hosts = append(hosts, r)
	}
	return hostClass{name: cf.Name, methods: methods, hosts: hosts}, nil
}

// IsSpliceOnly reports whether rawHost is on the embedded splice-only list
// (rules/splice.toml). Splice-only hosts are never intercepted and never
// receive a bound secret (spec 7.2).
func (e *Engine) IsSpliceOnly(rawHost string) bool {
	host, err := normalizeHost(rawHost)
	if err != nil {
		return false
	}
	s := e.snap.Load()
	return matchHostAny(s.spliceOnly, host)
}

func (s *policySnapshot) matchClass(host string) (hostClass, bool) {
	for _, cls := range s.classes {
		if matchHostAny(cls.hosts, host) {
			return cls, true
		}
	}
	return hostClass{}, false
}

// ShouldIntercept reports whether an allowed HTTPS connection to (rawHost, port)
// must be intercepted with the session CA rather than spliced (spec 7.2).
// Splice-only hosts and gateway-only model hosts are never intercepted.
func (e *Engine) ShouldIntercept(rawHost string, port int) (bool, string) {
	host, err := normalizeHost(rawHost)
	if err != nil || port < 1 || port > 65535 {
		return false, ""
	}
	s := e.snap.Load()
	if matchHostAny(s.spliceOnly, host) {
		return false, "splice_only"
	}
	if s.isGatewayHost(host) {
		return false, "gateway"
	}
	if hasScopedRuleForHost(s, host, port, e.now()) || e.hasActiveScopedOnce(host, port) {
		return true, "rule"
	}
	if _, ok := s.boundHosts[host]; ok {
		return true, "bound_secret"
	}
	if svc, ok := s.matchService(host); ok {
		return true, "service:" + svc.name
	}
	if s.isPushHost(host) {
		return true, "push"
	}
	if cls, ok := s.matchClass(host); ok {
		return true, "class:" + cls.name
	}
	if port != 22 && s.isDecoyHost(host) {
		return true, "class:decoy"
	}
	if s.unknown == UnknownClassify && classifyHasPathRule(host) {
		return true, "classify_path"
	}
	return false, ""
}

// HasPathRule reports whether any lock, deny, allow, live grant or service
// path rule for (rawHost, port) constrains the request path. When true,
// encoded slashes (%2f) are refused in canonical path checks so path rules
// cannot be bypassed.
func (e *Engine) HasPathRule(rawHost string, port int) bool {
	host, err := normalizeHost(rawHost)
	if err != nil {
		return false
	}
	s := e.snap.Load()
	now := e.now()
	for _, list := range [][]rule{s.locks, s.denies, s.allows, s.grants, s.agentRules} {
		for _, r := range list {
			if r.IsActive(now) && r.Path != "" && r.Matches(host, port) {
				return true
			}
		}
	}
	if e.hasActivePathOnce(host, port) {
		return true
	}
	if s.isPushHost(host) {
		return true
	}
	if svc, ok := s.matchService(host); ok && svc.name == "github" {
		return true
	}
	if s.unknown == UnknownClassify && classifyHasPathRule(host) {
		return true
	}
	return false
}

func hasScopedRuleForHost(s *policySnapshot, host string, port int, now time.Time) bool {
	for _, list := range [][]rule{s.locks, s.denies, s.allows, s.agentRules} {
		for _, r := range list {
			if r.IsHTTPScoped() && r.Matches(host, port) {
				return true
			}
		}
	}
	for _, r := range s.grants {
		if r.IsActive(now) && r.IsHTTPScoped() && r.Matches(host, port) {
			return true
		}
	}
	return false
}

func matchWholeHostRuleAt(rules []rule, host string, port int, now time.Time) (rule, bool) {
	for _, r := range rules {
		if r.IsActive(now) && !r.IsHTTPScoped() && r.Matches(host, port) {
			return r, true
		}
	}
	return rule{}, false
}

func matchScopedHTTPRuleAt(rules []rule, host string, port int, method, canonPath string, now time.Time) (rule, bool) {
	for _, r := range rules {
		if r.IsActive(now) && r.IsHTTPScoped() && r.MatchesHTTP(host, port, method, canonPath) {
			return r, true
		}
	}
	return rule{}, false
}

// DecideHTTP evaluates one canonicalized HTTP request (either inside an
// intercepted TLS tunnel or over the plain HTTP proxy) under deny-wins policy,
// explicit method/path rules and built-in class rules (registries and object
// stores limited to GET and HEAD by default).
func (e *Engine) DecideHTTP(req Request) Decision {
	return e.decideHTTP(req, false, ModeIntercept)
}

func (e *Engine) decideHTTP(req Request, consumeOnce bool, onceMode Mode) Decision {
	host, err := normalizeHost(req.Host)
	if err != nil {
		return Decision{Action: ActionDeny, Rule: "invalid", Why: err.Error()}
	}
	if req.Port < 1 || req.Port > 65535 {
		return Decision{Action: ActionDeny, Rule: "invalid", Why: fmt.Sprintf("invalid port %d", req.Port)}
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		return Decision{Action: ActionDeny, Rule: "invalid", Why: "missing HTTP method"}
	}
	canonPath := req.Path
	if canonPath == "" {
		canonPath = "/"
	}

	s := e.snap.Load()
	now := e.now()
	if r, ok := matchHTTPRule(s.locks, host, req.Port, method, canonPath); ok {
		return Decision{
			Action: ActionDeny,
			Rule:   "lock:" + r.Raw,
			Why:    e.denyMethodHint(host, req.Port, method, canonPath, "denied by lock"),
		}
	}
	if r, ok := matchHTTPRule(s.denies, host, req.Port, method, canonPath); ok {
		return Decision{
			Action: ActionDeny,
			Rule:   "deny:" + r.Raw,
			Why:    e.denyMethodHint(host, req.Port, method, canonPath, "denied by policy"),
		}
	}
	if s.isGatewayHost(host) {
		return Decision{Action: ActionDeny, Rule: "gateway:" + host, Why: gatewayDirectDenyHint(host)}
	}
	addrs, aerr := e.addressPolicy()
	if aerr != nil {
		return Decision{Action: ActionDeny, Rule: "range", Why: aerr.Error()}
	}
	if why, refused := checkLiteralIPRange(addrs, host, true, nil); refused {
		return Decision{Action: ActionDeny, Rule: "range", Why: why}
	}

	// Explicit scoped allow or grant (naming a method or path) matches directly
	// and can deliberately grant writes to a class-restricted host.
	if r, ok := matchScopedHTTPRule(s.allows, host, req.Port, method, canonPath); ok {
		return Decision{Action: ActionAllow, Mode: ModeIntercept, Rule: "allow:" + r.Raw, explicitIP: r.ExplicitIP}
	}
	if r, ok := matchScopedHTTPRuleAt(s.grants, host, req.Port, method, canonPath, now); ok {
		return Decision{Action: ActionAllow, Mode: ModeIntercept, Rule: "grant:" + r.Raw, explicitIP: r.ExplicitIP}
	}
	if r, ok := matchScopedHTTPRule(s.agentRules, host, req.Port, method, canonPath); ok {
		return Decision{Action: ActionAllow, Mode: ModeIntercept, Rule: "agent:" + s.agent, explicitIP: r.ExplicitIP}
	}

	// Otherwise check whether the host itself is permitted by an unscoped rule,
	// agent host, preset or unknown=allow.
	hostRule, explicitIP, hostAllowed := matchUnscopedHostAllow(s, host, req.Port, now)
	if !hostAllowed {
		return e.decideHTTPUnallowedHost(s, host, req.Port, method, canonPath, now, consumeOnce, onceMode)
	}
	if dec, ok := e.checkHTTPAllowedHostRange(s, addrs, host, req.Port, method, canonPath, explicitIP, consumeOnce, onceMode); ok {
		return dec
	}
	if dec, denied, svcChecked := e.checkHTTPServiceAndClass(s, host, req.Port, method, canonPath); denied {
		if consumeOnce {
			if m, ok := e.consumeScopedOnceHTTPMatch(host, req.Port, method, canonPath); ok {
				return Decision{Action: ActionAllow, Mode: onceMode, Rule: "once:" + m.raw, snap: m.snap, scopedOnce: true, explicitIP: m.explicitIP}
			}
		}
		return dec
	} else {
		allow := Decision{Action: ActionAllow, Mode: ModeIntercept, Rule: hostRule, serviceChecked: svcChecked, explicitIP: explicitIP}
		if hostRule == "unknown:allow" {
			allow.Why = "allowed by unknown=allow"
		}
		return allow
	}
}

func (e *Engine) checkHTTPAllowedHostRange(
	s *policySnapshot,
	addrs *AddressPolicy,
	host string,
	port int,
	method, canonPath string,
	explicitIP, consumeOnce bool,
	onceMode Mode,
) (Decision, bool) {
	allowLAN := s.preset == PresetOpen && s.lan
	var allowExp func(netip.Addr) bool
	if explicitIP {
		allowExp = func(netip.Addr) bool { return true }
	}
	why, refused := checkLiteralIPRange(addrs, host, allowLAN, allowExp)
	if !refused {
		return Decision{}, false
	}
	if consumeOnce && !explicitIP {
		if dec, ok := e.decideHTTPOnceForUnallowedHost(host, port, method, canonPath, onceMode); ok {
			return dec, true
		}
	}
	return Decision{Action: ActionDeny, Rule: "range", Why: why}, true
}

func (e *Engine) decideHTTPUnallowedHost(s *policySnapshot, host string, port int, method, canonPath string, now time.Time, consumeOnce bool, onceMode Mode) Decision {
	if pg, ok := s.matchPushHTTPRequest(host, port, method, canonPath); ok {
		return Decision{Action: ActionAllow, Mode: ModeIntercept, Rule: "push:" + pg.canonical}
	}
	if consumeOnce {
		if dec, ok := e.decideHTTPOnceForUnallowedHost(host, port, method, canonPath, onceMode); ok {
			return dec
		}
	}
	if hasScopedAllowForHost(s, host, port, now) || e.hasActiveScopedOnce(host, port) || s.hasPushHostGrant(host) {
		return Decision{
			Action: ActionDeny,
			Rule:   "method_path",
			Why:    e.denyMethodHint(host, port, method, canonPath, "method or path not allowed"),
		}
	}
	if s.unknown == UnknownAsk {
		return Decision{Action: ActionDeny, Rule: "unknown:ask", Why: e.DenyHint(host, port)}
	}
	if s.unknown == UnknownClassify {
		return Decision{Action: ActionDeny, Rule: "unknown:classify", Why: e.DenyHint(host, port)}
	}
	return Decision{Action: ActionDeny, Rule: "unknown:deny", Why: e.DenyHint(host, port)}
}

func (e *Engine) checkHTTPServiceAndClass(s *policySnapshot, host string, port int, method, canonPath string) (Decision, bool, bool) {
	// Token-minting endpoint denies take precedence over generic read-only class
	// rules so audit logs and hints cite service:mint specifically.
	if svc, ok := s.matchService(host); ok {
		for _, d := range svc.denies {
			if d.isMint && (d.method == "" || d.method == method) && matchPathPattern(d.path, canonPath) {
				return Decision{
					Action: ActionDeny,
					Rule:   "service:mint",
					Why:    e.denyMethodHint(host, port, method, canonPath, d.reason),
				}, true, false
			}
		}
	}

	// Built-in class rules restrict package registries and object stores to GET
	// and HEAD unless an explicit scoped allow rule above granted the method.
	// Classes with an empty method list (such as code_host) intercept without
	// restricting HTTP methods.
	if cls, ok := s.matchClass(host); ok && len(cls.methods) > 0 && !cls.methods[method] {
		return Decision{
			Action: ActionDeny,
			Rule:   "class:" + cls.name,
			Why:    e.denyClassHint(host, port, method, canonPath, cls.name),
		}, true, false
	}
	// Static service denies (GitHub REST, token-minting endpoints, registries)
	// also run here so direct DecideHTTP callers see them immediately.
	if !e.NeedsServiceBody(host, method, canonPath) {
		if sdec := e.CheckServiceRequest(host, port, method, canonPath, nil); !sdec.Allowed {
			return Decision{Action: ActionDeny, Rule: sdec.Rule, Why: sdec.Why}, true, false
		}
		return Decision{}, false, true
	}
	return Decision{}, false, false
}

func matchUnscopedHostAllow(s *policySnapshot, host string, port int, now time.Time) (ruleName string, explicitIP, allowed bool) {
	if r, ok := matchWholeHostRule(s.allows, host, port); ok {
		return "allow:" + r.Raw, r.ExplicitIP, true
	}
	if r, ok := matchWholeHostRuleAt(s.grants, host, port, now); ok {
		return "grant:" + r.Raw, r.ExplicitIP, true
	}
	if _, ok := matchWholeHostRule(s.agentRules, host, port); ok {
		return "agent:" + s.agent, false, true
	}
	if s.preset == PresetOpen {
		return "preset:open", false, true
	}
	if _, ok := matchWholeHostRule(s.presetList, host, port); ok {
		return "preset:" + string(s.preset), false, true
	}
	if s.unknown == UnknownAllow {
		return "unknown:allow", false, true
	}
	return "", false, false
}

func hasScopedAllowForHost(s *policySnapshot, host string, port int, now time.Time) bool {
	for _, list := range [][]rule{s.allows, s.agentRules} {
		for _, r := range list {
			if r.IsHTTPScoped() && r.Matches(host, port) {
				return true
			}
		}
	}
	for _, r := range s.grants {
		if r.IsActive(now) && r.IsHTTPScoped() && r.Matches(host, port) {
			return true
		}
	}
	return false
}

func (e *Engine) denyClassHint(host string, port int, method, canonPath, className string) string {
	target := formatHostPortTarget(host, port)
	label := "read-only host"
	switch className {
	case "registry":
		label = "package registry is read-only (GET and HEAD only)"
	case "object_store":
		label = "object store is read-only (GET and HEAD only)"
	}
	sess := e.Session()
	grantArg := api.ShellQuote(method + " " + target + "/*")
	if sess == "" {
		return fmt.Sprintf("%s: %s %s at %s is not allowed (%s). Try: %s policy allow %s", brand.Name, method, canonPath, target, label, brand.Name, grantArg)
	}
	return fmt.Sprintf("%s: %s %s at %s is not allowed in %s (%s). Try: %s policy allow %s --in %s", brand.Name, method, canonPath, target, sess, label, brand.Name, grantArg, api.ShellQuote(sess))
}

func (e *Engine) denyMethodHint(host string, port int, method, canonPath, reason string) string {
	target := formatHostPortTarget(host, port)
	sess := e.Session()
	grantArg := api.ShellQuote(method + " " + target + canonPath)
	if sess == "" {
		return fmt.Sprintf("%s: %s %s at %s is not allowed (%s). Try: %s policy allow %s", brand.Name, method, canonPath, target, reason, brand.Name, grantArg)
	}
	return fmt.Sprintf("%s: %s %s at %s is not allowed in %s (%s). Try: %s policy allow %s --in %s", brand.Name, method, canonPath, target, sess, reason, brand.Name, grantArg, api.ShellQuote(sess))
}
