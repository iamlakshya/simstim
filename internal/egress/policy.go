// Package egress makes every network connection and DNS answer for one walled
// session. It runs on the trusted side of the host without listening on any
// network port (decisions 0030 and 0031), enforces a flat deny-wins TOML
// policy, refuses private and special addresses, verifies TLS SNI and refuses
// ECH via crypto/tls, and emits one audit line per flow.
package egress

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

//go:embed rules/presets.toml rules/ranges.toml rules/splice.toml rules/registries.toml rules/object_stores.toml rules/code_hosts.toml rules/feed/malicious.json rules/github.toml rules/npm.toml rules/pypi.toml rules/crates.toml rules/goproxy.toml rules/secrets-patterns.toml
var rulesFS embed.FS

// Preset names the built-in network preset of a walled session.
type Preset string

const (
	// PresetLocked allows only the agent's own Egress hosts on port 443.
	PresetLocked Preset = "locked"
	// PresetBalanced allows locked hosts plus common package registries and code hosts on port 443.
	PresetBalanced Preset = "balanced"
	// PresetOpen allows every public host (and LAN ranges when network.lan is true)
	// outside always-refused ranges, host interfaces and locked or explicit denies.
	PresetOpen Preset = "open"
)

// Action is the policy decision for a flow or DNS query.
type Action string

const (
	// ActionAllow permits the flow or DNS query.
	ActionAllow Action = "allow"
	// ActionDeny refuses the flow or DNS query.
	ActionDeny Action = "deny"
)

// Mode says how an allowed flow is carried.
type Mode string

const (
	// ModeSplice forwards raw TCP bytes after the SNI check on port 443.
	ModeSplice Mode = "splice"
	// ModeIntercept terminates TLS with the per-session CA to enforce HTTP method/path and class rules.
	ModeIntercept Mode = "intercept"
	// ModeHTTP forwards an absolute-form plain HTTP proxy request.
	ModeHTTP Mode = "http"
	// ModeGateway proxies a plain-HTTP model API route over verified upstream TLS.
	ModeGateway Mode = "gateway"
)

// UnknownAction decides what happens when no rule matches a flow.
type UnknownAction string

const (
	// UnknownDeny refuses unmatched flows immediately (the v1 default).
	UnknownDeny UnknownAction = "deny"
	// UnknownAsk refuses unmatched flows immediately with the grant hint and,
	// in synthetic DNS mode, assigns a synthetic 198.18.0.0/15 IP without
	// querying upstream so the transparent flow reaches the policy engine.
	UnknownAsk UnknownAction = "ask"
	// UnknownAllow permits unmatched flows and logs them as "allow-unknown".
	UnknownAllow UnknownAction = "allow"
	// UnknownClassify evaluates unmatched flows through the five-step
	// destination classifier and optional judge (isolation spec 7.8).
	UnknownClassify UnknownAction = "classify"
)

// Request is one network flow or HTTP request for the policy engine to decide.
type Request struct {
	Host   string
	Port   int
	Method string
	Path   string
	Header http.Header
}

// Decision is the result of evaluating a Request against the session policy.
type Decision struct {
	Action         Action
	Mode           Mode
	Rule           string
	Why            string
	snap           *policySnapshot
	scopedOnce     bool
	serviceChecked bool
}

// Config is the TOML policy document for one walled session.
// Any deny rule beats any allow rule; locked denies cannot be overridden by
// live session grants.
type Config struct {
	Session    string               `toml:"session"`
	SessionID  string               `toml:"session_id"`
	Agent      string               `toml:"agent"`
	Sandbox    SandboxConfig        `toml:"sandbox"`
	Network    NetworkConfig        `toml:"network"`
	Classifier api.ClassifierConfig `toml:"classifier"`
	Lock       LockConfig           `toml:"lock"`
}

// SandboxConfig holds sandbox-level policy fields used by the egress process.
type SandboxConfig struct {
	Preset          Preset `toml:"preset"`
	PackageManagers string `toml:"package_managers"`
}

// NetworkConfig holds the session's allowlist, denylist, budgets and unknown action.
type NetworkConfig struct {
	Allow         []string            `toml:"allow"`
	Deny          []string            `toml:"deny"`
	LAN           *bool               `toml:"lan"`
	Push          []string            `toml:"push"`
	Unknown       UnknownAction       `toml:"unknown"`
	Hold          string              `toml:"hold"`
	AskOpen       string              `toml:"ask_open"`
	ModelTools    map[string][]string `toml:"model_tools"`
	MinReleaseAge string              `toml:"min_release_age"`
	ModelBudget   int64               `toml:"model_budget"`
	UploadBudget  string              `toml:"upload_budget"`
}

// LockConfig holds denies that no live session grant can override.
// Both `[lock] deny = [...]` and `[lock] network.deny = [...]` are accepted.
type LockConfig struct {
	Deny    []string          `toml:"deny"`
	Network LockNetworkConfig `toml:"network"`
}

// LockNetworkConfig matches `[lock] network.deny = [...]` from spec 8.3.
type LockNetworkConfig struct {
	Deny []string `toml:"deny"`
}

// ParsePolicy decodes a TOML session policy strictly, rejecting unknown keys.
func ParsePolicy(data []byte) (Config, error) {
	var cfg Config
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, formatPolicyTOMLError(err)
	}
	return cfg, nil
}

type policySnapshot struct {
	session           string
	sessionID         string
	agent             string
	preset            Preset
	lan               bool
	unknown           UnknownAction
	holdTimeout       time.Duration
	holdRaw           string
	askOpenTimeout    time.Duration
	askOpenRaw        string
	locks             []rule
	denies            []rule
	allows            []rule
	grants            []rule // live grants added at runtime
	pushGrants        []pushGrant
	agentRules        []rule
	presetList        []rule
	spliceOnly        []rule
	classes           []hostClass
	services          []compiledService
	boundHosts        map[string]struct{}
	gatewayHosts      map[string]struct{}
	decoyHosts        []string
	modelTools        map[string]map[string]bool
	minReleaseAgeDays int
	modelBudget       int64
	uploadBudget      int64
	classifier        api.ClassifierConfig
	reloadGen         uint64
}

// Engine evaluates network flows and DNS queries against a flat deny-wins
// session policy. All methods are safe for concurrent use; live updates swap
// the immutable policy snapshot atomically.
type Engine struct {
	mu        sync.Mutex // serializes live mutations (Allow, Deny, Reload, onceRules)
	snap      atomic.Pointer[policySnapshot]
	addrs     atomic.Pointer[AddressPolicy]
	reloadGen uint64
	onceSeq   uint64
	onceRules []onceRule
	nowFunc   func() time.Time
}

func (e *Engine) now() time.Time {
	if e != nil && e.nowFunc != nil {
		return e.nowFunc()
	}
	return time.Now()
}

// NewEngine compiles cfg into a policy Engine.
func NewEngine(cfg Config) (*Engine, error) {
	s, err := compileSnapshot(cfg, nil)
	if err != nil {
		return nil, err
	}
	ap, err := grant.BuiltinAddressPolicy()
	if err != nil {
		return nil, fmt.Errorf("egress: built-in address policy: %w", err)
	}
	e := &Engine{}
	e.snap.Store(s)
	e.addrs.Store(ap)
	return e, nil
}

func compileSnapshot(cfg Config, grants []rule) (*policySnapshot, error) {
	preset := cfg.Sandbox.Preset
	if preset == "" {
		preset = PresetOpen
	}
	lan := api.DefaultNetworkLAN
	if cfg.Network.LAN != nil {
		lan = *cfg.Network.LAN
	}
	switch preset {
	case PresetLocked, PresetBalanced, PresetOpen:
	default:
		return nil, fmt.Errorf("egress: unknown preset %q. Try: use locked, balanced or open", preset)
	}
	unknown := cfg.Network.Unknown
	if unknown == "" {
		unknown = UnknownDeny
	}
	switch unknown {
	case UnknownDeny, UnknownAsk, UnknownAllow, UnknownClassify:
	default:
		return nil, fmt.Errorf("egress: unknown network.unknown action %q. Try: use deny, ask, allow or classify", unknown)
	}
	classifierCfg, err := api.ValidateClassifierConfig(cfg.Classifier, unknown == UnknownClassify)
	if err != nil {
		return nil, fmt.Errorf("egress: %w", err)
	}
	if _, err := api.ParsePackageManagers(cfg.Sandbox.PackageManagers); err != nil {
		return nil, fmt.Errorf("egress: %w", err)
	}
	minAgeDays, _, err := api.ParseMinReleaseAge(cfg.Network.MinReleaseAge)
	if err != nil {
		return nil, fmt.Errorf("egress: %w", err)
	}
	if err := api.CheckModelBudget(cfg.Network.ModelBudget); err != nil {
		return nil, fmt.Errorf("egress: %w", err)
	}
	uploadBudgetBytes, _, err := api.ParseUploadBudget(cfg.Network.UploadBudget)
	if err != nil {
		return nil, fmt.Errorf("egress: %w", err)
	}
	holdDur, holdRaw, err := api.ParseNetworkHold(cfg.Network.Hold)
	if err != nil {
		return nil, fmt.Errorf("egress: %w", err)
	}
	askOpenDur, askOpenRaw, err := api.ParseNetworkAskOpen(cfg.Network.AskOpen)
	if err != nil {
		return nil, fmt.Errorf("egress: %w", err)
	}

	presets, err := builtinPresets()
	if err != nil {
		return nil, err
	}
	ruleSets, err := builtinRules()
	if err != nil {
		return nil, err
	}
	services, err := builtinServices()
	if err != nil {
		return nil, err
	}
	pushGrants, err := compilePushGrants(cfg.Network.Push)
	if err != nil {
		return nil, fmt.Errorf("egress: %w", err)
	}

	lockInputs := append(append([]string(nil), cfg.Lock.Deny...), cfg.Lock.Network.Deny...)
	locks, err := parseRules(lockInputs, true)
	if err != nil {
		return nil, fmt.Errorf("egress: lock rule: %w", err)
	}
	denies, err := parseRules(cfg.Network.Deny, true)
	if err != nil {
		return nil, fmt.Errorf("egress: deny rule: %w", err)
	}
	allows, err := parseRules(cfg.Network.Allow, false)
	if err != nil {
		return nil, fmt.Errorf("egress: allow rule: %w", err)
	}
	agentRules, err := compileAgentEgress(cfg.Agent)
	if err != nil {
		return nil, err
	}
	gwHosts, err := compileGatewayHosts(nil)
	if err != nil {
		return nil, err
	}
	modelTools, err := compileModelTools(cfg.Network.ModelTools)
	if err != nil {
		return nil, err
	}

	return &policySnapshot{
		session:           cfg.Session,
		sessionID:         cfg.SessionID,
		agent:             cfg.Agent,
		preset:            preset,
		lan:               lan,
		unknown:           unknown,
		holdTimeout:       holdDur,
		holdRaw:           holdRaw,
		askOpenTimeout:    askOpenDur,
		askOpenRaw:        askOpenRaw,
		locks:             locks,
		denies:            denies,
		allows:            allows,
		grants:            append([]rule(nil), grants...),
		pushGrants:        pushGrants,
		agentRules:        agentRules,
		presetList:        presets[preset],
		spliceOnly:        ruleSets.spliceOnly,
		classes:           ruleSets.classes,
		services:          services,
		boundHosts:        map[string]struct{}{},
		gatewayHosts:      gwHosts,
		modelTools:        modelTools,
		minReleaseAgeDays: minAgeDays,
		modelBudget:       cfg.Network.ModelBudget,
		uploadBudget:      uploadBudgetBytes,
		classifier:        classifierCfg,
	}, nil
}

// Reload replaces the policy atomically while preserving existing locked denies
// and clearing session grants.
func (e *Engine) Reload(cfg Config) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()
	s, err := compileSnapshot(cfg, nil)
	if err != nil {
		return err
	}
	if len(cur.locks) > 0 {
		s.locks = mergeLocks(cur.locks, s.locks)
	}
	if s.sessionID == "" {
		s.sessionID = cur.sessionID
	}
	for h := range cur.gatewayHosts {
		s.gatewayHosts[h] = struct{}{}
	}
	for h := range cur.boundHosts {
		s.boundHosts[h] = struct{}{}
	}
	s.decoyHosts = slices.Clone(cur.decoyHosts)
	e.onceRules = nil
	e.reloadGen++
	s.reloadGen = e.reloadGen
	e.snap.Store(s)
	return nil
}

// ErrPolicyLocked is returned by Engine.Allow when a locked deny covers the
// requested target.
var ErrPolicyLocked = errors.New("policy locked")

// Allow adds a live session allow rule atomically. It refuses targets covered
// by a locked deny or registered model gateway hosts.
func (e *Engine) Allow(target string) error {
	return e.AllowFor(target, time.Time{})
}

// AllowFor adds a live session allow rule that expires at expiresAt (zero means
// valid for the rest of the session; isolation spec 9.1 --for).
func (e *Engine) AllowFor(target string, expiresAt time.Time) error {
	r, err := parseRule(target, false)
	if err != nil {
		return err
	}
	r.ExpiresAt = expiresAt
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()
	if locked, pat := matchesAnyLock(cur.locks, r); locked {
		return fmt.Errorf("egress: %w: %q is locked by %q. Try: remove the lock from config before allowing it", ErrPolicyLocked, target, pat)
	}
	if r.Kind == ruleExactHost && cur.isGatewayHost(r.Host) {
		return fmt.Errorf("egress: %w: %s", ErrPolicyLocked, gatewayDirectDenyHint(r.Host))
	}
	next := *cur
	next.grants = append(append([]rule(nil), cur.grants...), r)
	e.snap.Store(&next)
	return nil
}

// Deny adds a live session deny rule atomically. Under deny-wins semantics it
// overrides any allow rule, preset or agent host for new flows.
func (e *Engine) Deny(target string) error {
	r, err := parseRule(target, true)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()
	next := *cur
	next.denies = append(append([]rule(nil), cur.denies...), r)
	e.snap.Store(&next)
	return nil
}

// Session returns the session display label used in 403 hints.
func (e *Engine) Session() string {
	return e.snap.Load().session
}

// Unknown returns the configured unknown-site action.
func (e *Engine) Unknown() UnknownAction {
	return e.snap.Load().unknown
}

// RegisterDecoyHosts records decoy host patterns (such as sts.amazonaws.com,
// sts.*.amazonaws.com, github.com and api.github.com) so ShouldIntercept treats
// them as an intercepted host class (isolation spec 21.7 rule 5).
func (e *Engine) RegisterDecoyHosts(hosts []string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()
	next := *cur
	next.decoyHosts = slices.Clone(hosts)
	e.snap.Store(&next)
}

func (s *policySnapshot) isDecoyHost(host string) bool {
	return matchDecoyHostAny(s.decoyHosts, host)
}

// Decide evaluates req under flat deny-wins policy semantics using the shared
// grant.EvaluateNet evaluator (decision 0064: one source of truth).
func (e *Engine) Decide(req Request) Decision {
	addrs, aerr := e.addressPolicy()
	if aerr != nil {
		return Decision{Action: ActionDeny, Rule: "range", Why: aerr.Error()}
	}
	s := e.snap.Load()
	res := grant.EvaluateNet(s.netPolicy(nil, false), grant.NetEvalOptions{
		Host:  req.Host,
		Port:  req.Port,
		Now:   e.now(),
		Addrs: addrs,
	})
	if res.Decision.Action == "allow" {
		mode := ModeSplice
		if strings.HasPrefix(res.EgressRule, "push:") {
			mode = ModeIntercept
		} else if intercept, _ := e.ShouldIntercept(req.Host, req.Port); intercept {
			mode = ModeIntercept
		}
		why := ""
		if res.EgressRule == "unknown:allow" {
			why = "allowed by unknown=allow"
		}
		return Decision{Action: ActionAllow, Mode: mode, Rule: res.EgressRule, Why: why}
	}
	why := res.Decision.Reason
	switch res.EgressRule {
	case "unknown:ask", "unknown:deny", "unknown:classify":
		if norm, err := normalizeHost(req.Host); err == nil {
			why = e.DenyHint(norm, req.Port)
		}
	case "range":
		if addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(req.Host), "[]")); err == nil {
			why = (&RefusedAddrError{Addr: addr.WithZone("").Unmap(), Reason: res.Decision.Reason}).Error()
		}
	}
	return Decision{Action: ActionDeny, Rule: res.EgressRule, Why: why}
}
