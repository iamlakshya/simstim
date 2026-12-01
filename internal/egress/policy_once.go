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
	if locked, pat := matchesAnyLock(cur.locks, r); locked {
		return fmt.Errorf("egress: %w: %q is locked by %q. Try: remove the lock from config before allowing it", ErrPolicyLocked, target, pat)
	}
	if r.Kind == ruleExactHost && cur.isGatewayHost(r.Host) {
		return fmt.Errorf("egress: %w: %s", ErrPolicyLocked, gatewayDirectDenyHint(r.Host))
	}
	e.onceSeq++
	id := fmt.Sprintf("once-%d", e.onceSeq)
	e.onceRules = append(e.onceRules, onceRule{id: id, rule: r, remaining: count})
	return nil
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
	// Only unknown flows may use a --once rule; locks, denies and gateway
	// hosts always win.
	if dec.Rule != "unknown:ask" && dec.Rule != "unknown:deny" && dec.Rule != "unknown:classify" {
		return dec
	}
	if raw, snap, ok := e.consumeOnce(host, req.Port); ok {
		mode := ModeSplice
		if intercept, _ := e.ShouldIntercept(host, req.Port); intercept {
			mode = ModeIntercept
		}
		return Decision{Action: ActionAllow, Mode: mode, Rule: "once:" + raw, snap: snap}
	}
	if raw, snap, ok := e.peekScopedOnce(host, req.Port); ok && !e.IsSpliceOnly(host) {
		return Decision{Action: ActionAllow, Mode: ModeIntercept, Rule: "once:scope:" + raw, snap: snap}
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
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.snap.Load()
	addrs, aerr := e.addressPolicy()
	if aerr != nil {
		return "", nil, false
	}
	for i := range e.onceRules {
		or := &e.onceRules[i]
		if or.remaining <= 0 || or.rule.IsHTTPScoped() || !or.rule.Matches(host, port) {
			continue
		}
		if !e.onceLiteralIPAllowed(s, addrs, host, or.rule) {
			continue
		}
		raw := or.rule.Raw
		or.remaining--
		if or.remaining <= 0 {
			e.onceRules = append(e.onceRules[:i], e.onceRules[i+1:]...)
		}
		return raw, s, true
	}
	return "", nil, false
}

func (e *Engine) peekScopedOnce(host string, port int) (string, *policySnapshot, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.snap.Load()
	addrs, aerr := e.addressPolicy()
	if aerr != nil {
		return "", nil, false
	}
	for _, or := range e.onceRules {
		if or.remaining <= 0 || !or.rule.IsHTTPScoped() || !or.rule.Matches(host, port) {
			continue
		}
		if !e.onceLiteralIPAllowed(s, addrs, host, or.rule) {
			continue
		}
		return or.rule.Raw, s, true
	}
	return "", nil, false
}

func (e *Engine) consumeOnceHTTP(host string, port int, method, canonPath string, scopedOnly bool) (string, bool, *policySnapshot, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.snap.Load()
	addrs, aerr := e.addressPolicy()
	if aerr != nil {
		return "", false, nil, false
	}
	for i := range e.onceRules {
		or := &e.onceRules[i]
		if or.remaining <= 0 || (scopedOnly && !or.rule.IsHTTPScoped()) {
			continue
		}
		if !or.rule.MatchesHTTP(host, port, method, canonPath) {
			continue
		}
		if !e.onceLiteralIPAllowed(s, addrs, host, or.rule) {
			continue
		}
		raw := or.rule.Raw
		scoped := or.rule.IsHTTPScoped()
		or.remaining--
		if or.remaining <= 0 {
			e.onceRules = append(e.onceRules[:i], e.onceRules[i+1:]...)
		}
		return raw, scoped, s, true
	}
	return "", false, nil, false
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
	return dec.Rule == "unknown:ask" || dec.Rule == "unknown:classify" ||
		(dec.Rule == "unknown:deny" && strings.HasPrefix(tunnelDec.Rule, "once:"))
}
