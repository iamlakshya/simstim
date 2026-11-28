package egress

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

type onceRule struct {
	id        string
	rule      rule
	remaining int
}

// HoldTimeout returns the configured per-flow hold timeout for explicit mode
// (default 20s, spec 7.2).
func (e *Engine) HoldTimeout() time.Duration {
	if d := e.snap.Load().holdTimeout; d > 0 {
		return d
	}
	return api.DefaultNetworkHoldDur
}

// AskOpenTimeout returns how long a held request remains open after its flows
// time out or disconnect (default 5m, spec 7.2).
func (e *Engine) AskOpenTimeout() time.Duration {
	if d := e.snap.Load().askOpenTimeout; d > 0 {
		return d
	}
	return api.DefaultAskOpenDur
}

// HoldString returns the configured hold duration string.
func (e *Engine) HoldString() string {
	if s := e.snap.Load().holdRaw; s != "" {
		return s
	}
	return api.DefaultNetworkHold
}

// AskOpenString returns the configured ask_open duration string.
func (e *Engine) AskOpenString() string {
	if s := e.snap.Load().askOpenRaw; s != "" {
		return s
	}
	return api.DefaultNetworkAskOpen
}

// CheckAllowable verifies that target is valid and not blocked by a lock or
// model gateway host without mutating the policy.
func (e *Engine) CheckAllowable(target string) (string, error) {
	r, err := parseRule(target, false)
	if err != nil {
		return "", err
	}
	cur := e.snap.Load()
	if locked, pat := matchesAnyLock(cur.locks, r); locked {
		return "", fmt.Errorf("egress: %w: %q is locked by %q. Try: remove the lock from config before allowing it", ErrPolicyLocked, target, pat)
	}
	if r.kind == ruleExactHost && cur.isGatewayHost(r.host) {
		return "", fmt.Errorf("egress: %w: %s", ErrPolicyLocked, gatewayDirectDenyHint(r.host))
	}
	return r.raw, nil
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
	if r.kind == ruleExactHost && cur.isGatewayHost(r.host) {
		return fmt.Errorf("egress: %w: %s", ErrPolicyLocked, gatewayDirectDenyHint(r.host))
	}
	e.onceSeq++
	id := fmt.Sprintf("once-%d", e.onceSeq)
	e.onceRules = append(e.onceRules, onceRule{id: id, rule: r, remaining: count})
	return nil
}

// DecideForFlow evaluates req and atomically consumes a matching --once rule
// when no static allow, preset, agent host or deny rule decides first.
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
	// Only unknown flows may consume a --once rule; locks, denies and gateway
	// hosts always win.
	if dec.Rule != "unknown:ask" && dec.Rule != "unknown:deny" {
		return dec
	}
	if raw, ok := e.consumeOnce(host, req.Port); ok {
		mode := ModeSplice
		if intercept, _ := e.ShouldIntercept(host, req.Port); intercept {
			mode = ModeIntercept
		}
		return Decision{Action: ActionAllow, Mode: mode, Rule: "once:" + raw}
	}
	return dec
}

// DecideHTTPForFlow evaluates a plain-HTTP forward-proxy request and consumes
// a matching --once rule when no static rule matches.
func (e *Engine) DecideHTTPForFlow(req Request) Decision {
	host, err := normalizeHost(req.Host)
	if err != nil {
		return Decision{Action: ActionDeny, Rule: "invalid", Why: err.Error()}
	}
	if req.Port < 1 || req.Port > 65535 {
		return Decision{Action: ActionDeny, Rule: "invalid", Why: fmt.Sprintf("invalid port %d", req.Port)}
	}
	dec := e.DecideHTTP(req)
	if dec.Action == ActionAllow {
		return dec
	}
	if dec.Rule != "unknown:ask" && dec.Rule != "unknown:deny" {
		return dec
	}
	if raw, ok := e.consumeOnce(host, req.Port); ok {
		return Decision{Action: ActionAllow, Mode: ModeHTTP, Rule: "once:" + raw}
	}
	return dec
}

func (e *Engine) consumeOnce(host string, port int) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.onceRules {
		if e.onceRules[i].remaining <= 0 {
			continue
		}
		if e.onceRules[i].rule.matches(host, port) {
			raw := e.onceRules[i].rule.raw
			e.onceRules[i].remaining--
			if e.onceRules[i].remaining <= 0 {
				e.onceRules = append(e.onceRules[:i], e.onceRules[i+1:]...)
			}
			return raw, true
		}
	}
	return "", false
}

// RemoveRule removes a session allow, live grant, session deny or --once rule
// matching idOrTarget (by rule ID or rule target text). Locks, agent hosts and
// built-in preset rules cannot be removed.
func (e *Engine) RemoveRule(idOrTarget string) (bool, error) {
	key := strings.TrimSpace(idOrTarget)
	if key == "" {
		return false, errors.New("egress: rule ID or target is empty. Try: pass a rule ID or target from policy ls")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()

	// Check locks first so removing a lock gives a clear policy_locked error.
	for _, r := range cur.locks {
		if ruleID("lock", "deny", r.raw) == key || strings.EqualFold(r.raw, key) {
			return false, fmt.Errorf("egress: %w: %q is a lock and cannot be removed from a session. Try: edit [lock] in config.toml", ErrPolicyLocked, r.raw)
		}
	}

	// Check --once rules.
	for i, or := range e.onceRules {
		if or.id == key || strings.EqualFold(or.rule.raw, key) {
			e.onceRules = append(e.onceRules[:i], e.onceRules[i+1:]...)
			return true, nil
		}
	}

	next := *cur
	removed := false
	next.grants, removed = removeMatchingRule(cur.grants, "session", "allow", key)
	if !removed {
		next.allows, removed = removeMatchingRule(cur.allows, "session", "allow", key)
	}
	if !removed {
		next.denies, removed = removeMatchingRule(cur.denies, "session", "deny", key)
	}
	if !removed {
		next.pushGrants, removed = removeMatchingPushGrant(cur.pushGrants, key)
	}
	if !removed {
		next.modelTools, removed = removeMatchingModelTools(cur.modelTools, key)
	}
	if !removed {
		return false, nil
	}
	e.snap.Store(&next)
	return true, nil
}

func removeMatchingModelTools(cur map[string]map[string]bool, key string) (map[string]map[string]bool, bool) {
	if len(cur) == 0 {
		return cur, false
	}
	for host, set := range cur {
		tools := sortedToolGrants(set)
		if len(tools) == 0 {
			continue
		}
		id := api.PolicyRuleID("session", "", "allow", api.DefaultPolicyDoor, host, "tools="+strings.Join(tools, ","))
		if id == key {
			next := cloneModelTools(cur)
			delete(next, host)
			return next, true
		}
	}
	return cur, false
}

func sortedToolGrants(set map[string]bool) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for name, ok := range set {
		if ok {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func removeMatchingPushGrant(list []pushGrant, key string) ([]pushGrant, bool) {
	_, _, normKey, normErr := api.NormalizePushRepo(key)
	for i, pg := range list {
		id := api.PolicyRuleID("session", "", "allow", string(api.DoorPush), pg.canonical, "")
		if id == key || strings.EqualFold(pg.canonical, key) || (normErr == nil && strings.EqualFold(pg.canonical, normKey)) {
			out := make([]pushGrant, 0, len(list)-1)
			out = append(out, list[:i]...)
			out = append(out, list[i+1:]...)
			return out, true
		}
	}
	return list, false
}

func removeMatchingRule(list []rule, layer, action, key string) ([]rule, bool) {
	for i, r := range list {
		if ruleID(layer, action, r.raw) == key || strings.EqualFold(r.raw, key) || strings.EqualFold(canonicalRuleTarget(r), key) {
			out := make([]rule, 0, len(list)-1)
			out = append(out, list[:i]...)
			out = append(out, list[i+1:]...)
			return out, true
		}
	}
	return list, false
}

// SnapshotRules returns the effective network rules in evaluation order, each
// with a stable rule ID and layer name.
func (e *Engine) SnapshotRules() []api.PolicyRule {
	e.mu.Lock()
	s := e.snap.Load()
	onceCopy := append([]onceRule(nil), e.onceRules...)
	e.mu.Unlock()

	out := make([]api.PolicyRule, 0, len(s.locks)+len(s.denies)+len(s.allows)+len(s.grants)+len(onceCopy)+len(s.agentRules)+len(s.presetList))
	addList := func(list []rule, action, layer string, removable bool) {
		for _, r := range list {
			out = append(out, api.PolicyRule{
				ID:        ruleID(layer, action, r.raw),
				Action:    action,
				Door:      api.DefaultPolicyDoor,
				Target:    r.raw,
				Layer:     layer,
				Removable: removable,
			})
		}
	}
	addList(s.locks, "deny", "lock", false)
	addList(s.denies, "deny", "session", true)
	for _, or := range onceCopy {
		if or.remaining <= 0 {
			continue
		}
		out = append(out, api.PolicyRule{
			ID:        or.id,
			Action:    "allow",
			Door:      api.DefaultPolicyDoor,
			Target:    or.rule.raw,
			Layer:     "session",
			Once:      or.remaining,
			Removable: true,
		})
	}
	addList(s.grants, "allow", "session", true)
	addList(s.allows, "allow", "session", true)
	for _, pg := range s.pushGrants {
		out = append(out, api.PolicyRule{
			ID:        api.PolicyRuleID("session", "", "allow", string(api.DoorPush), pg.canonical, ""),
			Action:    "allow",
			Door:      string(api.DoorPush),
			Target:    pg.canonical,
			Layer:     "session",
			Removable: true,
		})
	}
	if len(s.modelTools) > 0 {
		hosts := make([]string, 0, len(s.modelTools))
		for h := range s.modelTools {
			hosts = append(hosts, h)
		}
		slices.Sort(hosts)
		for _, h := range hosts {
			tools := sortedToolGrants(s.modelTools[h])
			if len(tools) == 0 {
				continue
			}
			out = append(out, api.PolicyRule{
				ID:        api.PolicyRuleID("session", "", "allow", api.DefaultPolicyDoor, h, "tools="+strings.Join(tools, ",")),
				Action:    "allow",
				Door:      api.DefaultPolicyDoor,
				Target:    h,
				Layer:     "session",
				Tools:     tools,
				Removable: true,
			})
		}
	}
	if s.agent != "" {
		addList(s.agentRules, "allow", "agent:"+s.agent, false)
	}
	addList(s.presetList, "allow", "preset:"+string(s.preset), false)
	return out
}

// ruleID computes the deterministic rule identifier of spec 8.2 via api.PolicyRuleID.
func ruleID(layer, action, target string) string {
	kind, name, _ := strings.Cut(layer, ":")
	return api.PolicyRuleID(kind, name, action, api.DefaultPolicyDoor, strings.ToLower(strings.TrimSpace(target)), "")
}

func canonicalRuleTarget(r rule) string {
	if r.kind == ruleExactHost && r.port == 443 {
		return r.host
	}
	if r.kind == ruleExactHost && r.port > 0 {
		return net.JoinHostPort(r.host, strconv.Itoa(r.port))
	}
	return r.raw
}

func formatHostPortTarget(host string, port int) string {
	if port == 0 || port == 443 {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// AllowExplicitIP reports whether addr was explicitly granted by IP or CIDR in
// the session policy (and is not denied by a lock or deny rule).
func (e *Engine) AllowExplicitIP(addr netip.Addr, port int) bool {
	if !addr.IsValid() {
		return false
	}
	clean := addr.WithZone("").Unmap()
	host := clean.String()
	s := e.snap.Load()
	if _, ok := matchWholeHostRule(s.locks, host, port); ok {
		return false
	}
	if _, ok := matchWholeHostRule(s.denies, host, port); ok {
		return false
	}
	for _, list := range [][]rule{s.allows, s.grants} {
		for _, r := range list {
			if r.explicitIP && r.matches(host, port) {
				return true
			}
		}
	}
	return false
}

// LAN reports the configured network.lan boolean (default true).
func (e *Engine) LAN() bool {
	return e.snap.Load().lan
}

// AllowsLAN reports whether private LAN ranges (10/8, 172.16/12, 192.168/16,
// 100.64/10 and fc00::/7) are permitted by the active policy (decision 0060):
// true only under preset = "open" when network.lan is true.
func (e *Engine) AllowsLAN() bool {
	s := e.snap.Load()
	return s.preset == PresetOpen && s.lan
}

// DenyResolvedIP reports whether a resolved IP address matches any locked or
// explicit deny rule in the session policy.
func (e *Engine) DenyResolvedIP(addr netip.Addr, port int) bool {
	if !addr.IsValid() {
		return false
	}
	host := addr.WithZone("").Unmap().String()
	s := e.snap.Load()
	if _, ok := matchWholeHostRule(s.locks, host, port); ok {
		return true
	}
	if _, ok := matchWholeHostRule(s.denies, host, port); ok {
		return true
	}
	return false
}
