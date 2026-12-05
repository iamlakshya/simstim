package egress

import (
	"fmt"
	"net/netip"
	"strings"
)

type onceRule struct {
	id        string
	rule      rule
	remaining int
}

// AllowOnce adds a one-shot session allow rule with count remaining uses
// (default 1). Each matching flow atomically consumes one use so two concurrent
// flows cannot both consume a single --once grant (isolation spec 7.2 & 9.1).
func (e *Engine) AllowOnce(target string, count int) error {
	if count <= 0 {
		count = 1
	}
	r, err := parseRule(target, false)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()
	if err := checkRuleAllowable(cur, target, r); err != nil {
		return err
	}
	e.onceSeq++
	id := fmt.Sprintf("once-%d", e.onceSeq)
	e.onceRules = append(e.onceRules, onceRule{id: id, rule: r, remaining: count})
	return nil
}

type onceGrantMatch struct {
	raw        string
	snap       *policySnapshot
	explicitIP bool
}

func decisionAllowsExplicitIP(dec Decision) bool {
	if dec.explicitIP {
		return true
	}
	if !strings.HasPrefix(dec.Rule, "once:") {
		return false
	}
	raw := strings.TrimPrefix(dec.Rule, "once:scope:")
	raw = strings.TrimPrefix(raw, "once:")
	r, err := parseRule(raw, false)
	return err == nil && r.ExplicitIP
}

func wholeHostBlockedBySnapshot(s *policySnapshot, host string, port int) bool {
	if _, denied := matchWholeHostRule(s.locks, host, port); denied {
		return true
	}
	if _, denied := matchWholeHostRule(s.denies, host, port); denied {
		return true
	}
	return s.isGatewayHost(host)
}

func (e *Engine) httpBlockedBySnapshot(s *policySnapshot, host string, port int, method, canonPath string) (Decision, bool) {
	if r, denied := matchHTTPRule(s.locks, host, port, method, canonPath); denied {
		return Decision{
			Action: ActionDeny,
			Rule:   "lock:" + r.Raw,
			Why:    e.denyMethodHint(host, port, method, canonPath, "denied by lock"),
		}, true
	}
	if r, denied := matchHTTPRule(s.denies, host, port, method, canonPath); denied {
		return Decision{
			Action: ActionDeny,
			Rule:   "deny:" + r.Raw,
			Why:    e.denyMethodHint(host, port, method, canonPath, "denied by policy"),
		}, true
	}
	if s.isGatewayHost(host) {
		return Decision{Action: ActionDeny, Rule: "gateway:" + host, Why: gatewayDirectDenyHint(host)}, true
	}
	return Decision{}, false
}

// DecideForFlow evaluates req and atomically consumes a matching unscoped
// --once rule when no static allow, preset, agent host or deny rule decides
// first. HTTP-scoped --once rules are preserved through CONNECT and cause the
// tunnel to intercept so DecideHTTPForFlow enforces and consumes them on the
// matching HTTP request.
func (e *Engine) DecideForFlow(req Request) Decision {
	host, err := normalizeHost(req.Host)
	if err != nil {
		return Decision{Action: ActionDeny, Rule: "invalid", Why: err.Error()}
	}
	if req.Port < 1 || req.Port > 65535 {
		return Decision{Action: ActionDeny, Rule: "invalid", Why: fmt.Sprintf("invalid port %d", req.Port)}
	}
	dec := e.Decide(req)
	if dec.Action == ActionAllow {
		return dec
	}
	// Unknown flows — and private-IP range refusals where an explicit-IP --once
	// grant lifts the LAN block — may use a --once rule; locks, denies, gateway
	// hosts and hard range blocks (loopback, metadata, host interfaces) always win.
	if dec.Rule != "unknown:ask" && dec.Rule != "unknown:deny" && dec.Rule != "unknown:classify" && dec.Rule != "range" {
		return dec
	}
	if m, ok := e.consumeOnceMatch(host, req.Port); ok {
		mode := ModeSplice
		if intercept, _ := e.ShouldIntercept(host, req.Port); intercept {
			mode = ModeIntercept
		}
		return Decision{Action: ActionAllow, Mode: mode, Rule: "once:" + m.raw, snap: m.snap, explicitIP: m.explicitIP}
	}
	if m, ok := e.peekScopedOnceMatch(host, req.Port); ok && !e.IsSpliceOnly(host) {
		return Decision{Action: ActionAllow, Mode: ModeIntercept, Rule: "once:scope:" + m.raw, snap: m.snap, explicitIP: m.explicitIP}
	}
	return dec
}

// DecideHTTPForFlow evaluates an HTTP request (either plain-HTTP forward proxy
// or inside an intercepted TLS tunnel) and atomically consumes a matching
// --once rule when needed.
func (e *Engine) DecideHTTPForFlow(req Request) Decision {
	return e.decideHTTP(req, true, ModeHTTP)
}

func (e *Engine) onceLiteralIPAllowed(s *policySnapshot, addrs *AddressPolicy, host string, r rule) bool {
	allowLAN := s.preset == PresetOpen && s.lan
	var allowExp func(netip.Addr) bool
	if r.ExplicitIP {
		allowExp = func(netip.Addr) bool { return true }
	}
	_, refused := checkLiteralIPRange(addrs, host, allowLAN, allowExp)
	return !refused
}

func (e *Engine) consumeOnce(host string, port int) (string, *policySnapshot, bool) {
	m, ok := e.consumeOnceMatch(host, port)
	return m.raw, m.snap, ok
}

func (e *Engine) consumeOnceMatch(host string, port int) (onceGrantMatch, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.snap.Load()
	if wholeHostBlockedBySnapshot(s, host, port) {
		return onceGrantMatch{}, false
	}
	addrs, aerr := e.addressPolicy()
	if aerr != nil {
		return onceGrantMatch{}, false
	}
	for i := range e.onceRules {
		or := &e.onceRules[i]
		if or.remaining <= 0 || or.rule.IsHTTPScoped() || !or.rule.Matches(host, port) {
			continue
		}
		if !e.onceLiteralIPAllowed(s, addrs, host, or.rule) {
			continue
		}
		match := onceGrantMatch{raw: or.rule.Raw, snap: s, explicitIP: or.rule.ExplicitIP}
		or.remaining--
		if or.remaining <= 0 {
			e.onceRules = append(e.onceRules[:i], e.onceRules[i+1:]...)
		}
		return match, true
	}
	return onceGrantMatch{}, false
}

func (e *Engine) peekScopedOnce(host string, port int) (string, *policySnapshot, bool) {
	m, ok := e.peekScopedOnceMatch(host, port)
	return m.raw, m.snap, ok
}

func (e *Engine) hasMatchingUnscopedOnce(host string, port int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.snap.Load()
	if wholeHostBlockedBySnapshot(s, host, port) {
		return false
	}
	addrs, aerr := e.addressPolicy()
	if aerr != nil {
		return false
	}
	for _, or := range e.onceRules {
		if or.remaining <= 0 || or.rule.IsHTTPScoped() || !or.rule.Matches(host, port) {
			continue
		}
		if !e.onceLiteralIPAllowed(s, addrs, host, or.rule) {
			continue
		}
		return true
	}
	return false
}

func (e *Engine) peekScopedOnceMatch(host string, port int) (onceGrantMatch, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.snap.Load()
	if wholeHostBlockedBySnapshot(s, host, port) {
		return onceGrantMatch{}, false
	}
	addrs, aerr := e.addressPolicy()
	if aerr != nil {
		return onceGrantMatch{}, false
	}
	for _, or := range e.onceRules {
		if or.remaining <= 0 || !or.rule.IsHTTPScoped() || !or.rule.Matches(host, port) {
			continue
		}
		if !e.onceLiteralIPAllowed(s, addrs, host, or.rule) {
			continue
		}
		return onceGrantMatch{raw: or.rule.Raw, snap: s, explicitIP: or.rule.ExplicitIP}, true
	}
	return onceGrantMatch{}, false
}

func (e *Engine) consumeScopedOnceHTTP(host string, port int, method, canonPath string) (string, *policySnapshot, bool) {
	m, ok := e.consumeScopedOnceHTTPMatch(host, port, method, canonPath)
	return m.raw, m.snap, ok
}

func (e *Engine) consumeScopedOnceHTTPMatch(host string, port int, method, canonPath string) (onceGrantMatch, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.snap.Load()
	if _, blocked := e.httpBlockedBySnapshot(s, host, port, method, canonPath); blocked {
		return onceGrantMatch{}, false
	}
	addrs, aerr := e.addressPolicy()
	if aerr != nil {
		return onceGrantMatch{}, false
	}
	for i := range e.onceRules {
		or := &e.onceRules[i]
		if or.remaining <= 0 || !or.rule.IsHTTPScoped() {
			continue
		}
		if !or.rule.MatchesHTTP(host, port, method, canonPath) {
			continue
		}
		if !e.onceLiteralIPAllowed(s, addrs, host, or.rule) {
			continue
		}
		match := onceGrantMatch{raw: or.rule.Raw, snap: s, explicitIP: or.rule.ExplicitIP}
		or.remaining--
		if or.remaining <= 0 {
			e.onceRules = append(e.onceRules[:i], e.onceRules[i+1:]...)
		}
		return match, true
	}
	return onceGrantMatch{}, false
}

func (e *Engine) decideHTTPOnceForUnallowedHost(host string, port int, method, canonPath string, onceMode Mode) (Decision, bool) {
	// Explicit HTTP-scoped --once grants deliberately lift class and static
	// service denies, matching explicit scoped allow/grant rules.
	if m, ok := e.consumeScopedOnceHTTPMatch(host, port, method, canonPath); ok {
		return Decision{Action: ActionAllow, Mode: onceMode, Rule: "once:" + m.raw, snap: m.snap, scopedOnce: true, explicitIP: m.explicitIP}, true
	}
	// Validate current locks/denies/gateway, service/class rules, and unscoped
	// --once consumption under the same lock so a concurrent deny cannot be
	// bypassed and a class/service refusal does not burn the one-shot grant.
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()
	if denyDec, blocked := e.httpBlockedBySnapshot(cur, host, port, method, canonPath); blocked {
		return denyDec, true
	}
	addrs, aerr := e.addressPolicy()
	if aerr != nil {
		return Decision{}, false
	}
	idx := -1
	for i := range e.onceRules {
		or := &e.onceRules[i]
		if or.remaining <= 0 || or.rule.IsHTTPScoped() || !or.rule.Matches(host, port) {
			continue
		}
		if !e.onceLiteralIPAllowed(cur, addrs, host, or.rule) {
			continue
		}
		idx = i
		break
	}
	if idx < 0 {
		return Decision{}, false
	}
	dec, denied, svcChecked := e.checkHTTPServiceAndClass(cur, host, port, method, canonPath)
	if denied {
		return dec, true
	}
	or := &e.onceRules[idx]
	raw := or.rule.Raw
	explicitIP := or.rule.ExplicitIP
	or.remaining--
	if or.remaining <= 0 {
		e.onceRules = append(e.onceRules[:idx], e.onceRules[idx+1:]...)
	}
	return Decision{Action: ActionAllow, Mode: onceMode, Rule: "once:" + raw, snap: cur, serviceChecked: svcChecked, explicitIP: explicitIP}, true
}

func (e *Engine) hasActiveScopedOnce(host string, port int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, or := range e.onceRules {
		if or.remaining > 0 && or.rule.IsHTTPScoped() && or.rule.Matches(host, port) {
			return true
		}
	}
	return false
}

func (e *Engine) hasActivePathOnce(host string, port int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, or := range e.onceRules {
		if or.remaining > 0 && or.rule.Path != "" && or.rule.Matches(host, port) {
			return true
		}
	}
	return false
}

func (e *Engine) mayReuseTunnelDecision(dec, tunnelDec Decision) bool {
	if tunnelDec.Action != ActionAllow || strings.HasPrefix(tunnelDec.Rule, "once:scope:") {
		return false
	}
	if dec.Rule == "unknown:ask" || dec.Rule == "unknown:classify" {
		return isOneShotDecision(tunnelDec)
	}
	if !strings.HasPrefix(tunnelDec.Rule, "once:") {
		return false
	}
	return dec.Rule == "unknown:deny" || dec.Rule == "method_path" || (dec.Rule == "range" && decisionAllowsExplicitIP(tunnelDec))
}

func (e *Engine) reuseTunnelDecision(dec, tunnelDec Decision, host string, port int, method, canonPath string) (Decision, bool) {
	if !e.mayReuseTunnelDecision(dec, tunnelDec) {
		return Decision{}, false
	}
	s := e.snap.Load()
	if tunnelDec.snap != nil && tunnelDec.snap != s {
		return Decision{}, false
	}
	denyDec, denied, svcChecked := e.checkHTTPServiceAndClass(s, host, port, method, canonPath)
	if denied {
		return denyDec, true
	}
	reused := tunnelDec
	reused.Mode = ModeIntercept
	reused.serviceChecked = svcChecked
	return reused, true
}
