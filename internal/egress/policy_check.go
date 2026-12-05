package egress

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

func (s *policySnapshot) netPolicy(once []rule, askPaused bool) grant.NetPolicy {
	var pushHosts map[string]string
	if len(s.pushGrants) > 0 {
		pushHosts = make(map[string]string, len(s.pushGrants))
		for _, pg := range s.pushGrants {
			if _, exists := pushHosts[pg.host]; !exists {
				pushHosts[pg.host] = pg.canonical
			}
		}
	}
	return grant.NetPolicy{
		Agent:        s.agent,
		Preset:       string(s.preset),
		LAN:          s.lan,
		Unknown:      string(s.unknown),
		AskPaused:    askPaused,
		Locks:        s.locks,
		Denies:       s.denies,
		Allows:       s.allows,
		Grants:       s.grants,
		Once:         once,
		AgentRules:   s.agentRules,
		PresetRules:  s.presetList,
		PushHosts:    pushHosts,
		GatewayHosts: s.gatewayHosts,
	}
}

// SetAddressPolicy binds the live AddressPolicy (with the host's own interface
// addresses) to the Engine so Decide, DecideHTTP and CheckTarget enforce the
// exact same refused ranges and host interface rules as SafeDialer.
func (e *Engine) SetAddressPolicy(ap *AddressPolicy) {
	if e == nil {
		return
	}
	e.addrs.Store(ap)
}

func (e *Engine) addressPolicy() (*AddressPolicy, error) {
	if e != nil {
		if ap := e.addrs.Load(); ap != nil {
			return ap, nil
		}
	}
	ap, err := grant.BuiltinAddressPolicy()
	if err != nil {
		return nil, fmt.Errorf("egress: built-in address policy: %w", err)
	}
	return ap, nil
}

func (e *Engine) activeOnceRules() []rule {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.onceRules) == 0 {
		return nil
	}
	out := make([]rule, 0, len(e.onceRules))
	for _, or := range e.onceRules {
		if or.remaining > 0 {
			out = append(out, or.rule)
		}
	}
	return out
}

// CheckTarget evaluates a policy-check target against the live Engine policy,
// live grants, active --once rules (without consuming them) and addrs.
func (e *Engine) CheckTarget(door, target, agentOverride string, addrs *AddressPolicy, askPaused bool) api.PolicyDecision {
	if door == "" {
		door = string(api.DoorNet)
	}
	if door == string(api.DoorPush) {
		return e.checkPushTarget(target)
	}
	cand, err := grant.CheckHost(target, false, true)
	if err != nil {
		return api.PolicyDecision{
			Action: "deny",
			Door:   door,
			Target: target,
			Rule:   "invalid",
			Layer:  "built-in",
			Reason: err.Error(),
		}
	}
	s := e.snap.Load()
	now := e.now()
	onceRules := e.activeOnceRules()
	np := s.netPolicy(onceRules, askPaused)
	if agentOverride != "" && np.Agent == "" {
		np.Agent = agentOverride
		if ar, aerr := compileAgentEgress(agentOverride); aerr == nil {
			np.AgentRules = ar
		}
	}
	if addrs == nil {
		var aerr error
		addrs, aerr = e.addressPolicy()
		if aerr != nil {
			return api.PolicyDecision{
				Action: "deny",
				Door:   door,
				Target: cand.Canonical,
				Rule:   "range",
				Layer:  "built-in",
				Reason: aerr.Error(),
			}
		}
	}
	opts := grant.NetEvalOptions{
		Host:     cand.Host,
		Port:     cand.Port,
		Target:   cand.Canonical,
		Method:   cand.Method,
		Path:     cand.Path,
		Now:      now,
		Addrs:    addrs,
		PeekOnce: true,
	}
	if cand.IsIP {
		opts.Prefix = cand.Prefix
	}
	res := grant.EvaluateNet(np, opts)
	if (cand.Method != "" || cand.Path != "") && !cand.Wildcard {
		return e.refineHTTPCheckDecision(s, onceRules, np.AgentRules, door, cand, now, res)
	}
	return res.Decision
}

func (e *Engine) refineHTTPCheckDecision(
	s *policySnapshot,
	onceRules, agentRules []rule,
	door string,
	cand grant.HostCheckResult,
	now time.Time,
	res grant.NetEvalResult,
) api.PolicyDecision {
	port := cand.Port
	if port == 0 {
		port = 443
	}
	canonPath := cand.Path
	if canonPath == "" {
		canonPath = "/"
	}
	if res.Decision.IsUnknown {
		if hasScopedAllowForHost(s, cand.Host, port, now) || hasScopedOnceRuleForHost(onceRules, cand.Host, port) || s.hasPushHostGrant(cand.Host) {
			return api.PolicyDecision{
				Action: "deny",
				Door:   door,
				Target: cand.Canonical,
				Rule:   "method_path",
				Layer:  "built-in",
				Reason: e.denyMethodHint(cand.Host, port, cand.Method, canonPath, "method or path not allowed"),
			}
		}
		return res.Decision
	}
	if res.Decision.Action != "allow" || cand.Method == "" {
		return res.Decision
	}
	// Explicit HTTP-scoped allows, grants, agent rules and --once rules lift
	// built-in class and static service denies (matching decideHTTP without
	// consuming any --once grant).
	if hasExplicitScopedHTTPAllow(s, onceRules, agentRules, cand.Host, port, cand.Method, canonPath, now) {
		return res.Decision
	}
	if strings.HasPrefix(res.EgressRule, "push:") {
		if _, ok := s.matchPushHTTPRequest(cand.Host, port, cand.Method, canonPath); !ok {
			return api.PolicyDecision{
				Action: "deny",
				Door:   door,
				Target: cand.Canonical,
				Rule:   "method_path",
				Layer:  "built-in",
				Reason: e.denyMethodHint(cand.Host, port, cand.Method, canonPath, "method or path not allowed"),
			}
		}
		return res.Decision
	}
	if sdec, denied, _ := e.checkHTTPServiceAndClass(s, cand.Host, port, cand.Method, canonPath); denied {
		return api.PolicyDecision{
			Action: "deny",
			Door:   door,
			Target: cand.Canonical,
			Rule:   sdec.Rule,
			Layer:  "built-in",
			Reason: sdec.Why,
		}
	}
	return res.Decision
}

func hasScopedOnceRuleForHost(rules []rule, host string, port int) bool {
	for _, r := range rules {
		if r.IsHTTPScoped() && r.Matches(host, port) {
			return true
		}
	}
	return false
}

func hasExplicitScopedHTTPAllow(s *policySnapshot, onceRules, agentRules []rule, host string, port int, method, canonPath string, now time.Time) bool {
	if _, ok := matchScopedHTTPRule(s.allows, host, port, method, canonPath); ok {
		return true
	}
	if _, ok := matchScopedHTTPRuleAt(s.grants, host, port, method, canonPath, now); ok {
		return true
	}
	if _, ok := matchScopedHTTPRule(agentRules, host, port, method, canonPath); ok {
		return true
	}
	if _, ok := matchScopedHTTPRule(onceRules, host, port, method, canonPath); ok {
		return true
	}
	return false
}

func (e *Engine) checkPushTarget(target string) api.PolicyDecision {
	host, repoPath, canon, err := api.NormalizePushRepo(target)
	if err != nil {
		return api.PolicyDecision{
			Action: "deny",
			Door:   string(api.DoorPush),
			Target: strings.TrimSpace(target),
			Rule:   "invalid",
			Layer:  "built-in",
			Reason: err.Error(),
		}
	}
	s := e.snap.Load()
	if s.hasPushGrant(host, repoPath) {
		return api.PolicyDecision{
			Action: "allow",
			Door:   string(api.DoorPush),
			Target: canon,
			RuleID: api.PolicyRuleID("session", "", "allow", string(api.DoorPush), canon, ""),
			Rule:   canon,
			Layer:  "session",
			Reason: "allowed by push grant",
		}
	}
	return api.PolicyDecision{
		Action:    "deny",
		Door:      string(api.DoorPush),
		Target:    canon,
		Layer:     "built-in",
		Reason:    "no push grant matched",
		IsUnknown: true,
	}
}

// CheckPolicy evaluates a target against the running Server's live Engine,
// live AddressPolicy (including the host's own network interface addresses)
// and hold manager state.
func (s *Server) CheckPolicy(door, target, agent string) api.PolicyDecision {
	askPaused := s.Holds != nil && s.Holds.IsPaused()
	return s.Engine.CheckTarget(door, target, agent, s.Addrs, askPaused)
}

func checkLiteralIPRange(addrs *AddressPolicy, host string, allowLAN bool, allowExplicit func(netip.Addr) bool) (string, bool) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", false
	}
	if addrs == nil {
		return "egress: address policy unavailable; literal IP addresses are refused. Try: restart the session", true
	}
	if rerr := addrs.CheckAddrPolicy(addr.WithZone("").Unmap(), allowLAN, allowExplicit); rerr != nil {
		return rerr.Error(), true
	}
	return "", false
}
