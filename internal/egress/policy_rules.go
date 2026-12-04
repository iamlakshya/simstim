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
	"github.com/iamlakshya/simstim/internal/grant"
)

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

func checkRuleAllowable(cur *policySnapshot, target string, r rule) error {
	if locked, pat := matchesAnyLock(cur.locks, r); locked {
		return fmt.Errorf("egress: %w: %q is locked by %q. Try: remove the lock from config before allowing it", ErrPolicyLocked, target, pat)
	}
	if r.Kind == ruleExactHost && cur.isGatewayHost(r.Host) {
		return fmt.Errorf("egress: %w: %s", ErrPolicyLocked, gatewayDirectDenyHint(r.Host))
	}
	return nil
}

// CheckAllowable verifies that target is valid and not blocked by a lock or
// model gateway host without mutating the policy.
func (e *Engine) CheckAllowable(target string) (string, error) {
	r, err := parseRule(target, false)
	if err != nil {
		return "", err
	}
	if err := checkRuleAllowable(e.snap.Load(), target, r); err != nil {
		return "", err
	}
	return r.Raw, nil
}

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
	cur := e.snap.Load()
	if err := checkRuleAllowable(cur, target, r); err != nil {
		e.mu.Unlock()
		return err
	}
	next := *cur
	next.grants = append(append([]rule(nil), cur.grants...), r)
	e.snap.Store(&next)
	e.mu.Unlock()
	if !expiresAt.IsZero() {
		e.notifyGrantChange()
	}
	return nil
}

// NextGrantExpiry returns the earliest non-zero expiry deadline among active
// session grants.
func (e *Engine) NextGrantExpiry() (time.Time, bool) {
	if e == nil {
		return time.Time{}, false
	}
	var earliest time.Time
	for _, g := range e.snap.Load().grants {
		if g.ExpiresAt.IsZero() {
			continue
		}
		if earliest.IsZero() || g.ExpiresAt.Before(earliest) {
			earliest = g.ExpiresAt
		}
	}
	return earliest, !earliest.IsZero()
}

// PruneExpiredGrants removes timed session grants whose ExpiresAt deadline has
// passed and atomically publishes the updated snapshot.
func (e *Engine) PruneExpiredGrants() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()
	if len(cur.grants) == 0 {
		return false
	}
	now := e.now()
	kept := make([]rule, 0, len(cur.grants))
	removed := false
	for _, g := range cur.grants {
		if !g.ExpiresAt.IsZero() && !now.Before(g.ExpiresAt) {
			removed = true
			continue
		}
		kept = append(kept, g)
	}
	if !removed {
		return false
	}
	next := *cur
	next.grants = kept
	e.snap.Store(&next)
	return true
}

// RemoveRule removes a session allow, live grant, session deny or --once rule
// matching idOrTarget (by rule ID or rule target text). Locks, agent hosts and
// built-in preset rules cannot be removed.
func (e *Engine) RemoveRule(idOrTarget string) (bool, error) {
	key := strings.TrimSpace(idOrTarget)
	if key == "" {
		return false, errors.New("egress: rule ID or target is empty. Try: pass a rule ID or target from policy ls")
	}
	removedGrant := false
	defer func() {
		if removedGrant {
			e.notifyGrantChange()
		}
	}()
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.snap.Load()

	normKey := normalizeRuleTarget(key)
	// Check locks first so removing a lock gives a clear policy_locked error.
	for _, r := range cur.locks {
		if ruleMatchesKey(r, "lock", "deny", key, normKey) {
			return false, fmt.Errorf("egress: %w: %q is a lock and cannot be removed from a session. Try: edit [lock] in config.toml", ErrPolicyLocked, r.Raw)
		}
	}

	// Check --once rules.
	for i, or := range e.onceRules {
		if or.id == key || normalizeRuleTarget(or.rule.Raw) == normKey || (!or.rule.IsHTTPScoped() && canonicalRuleTarget(or.rule) == normKey) {
			e.onceRules = append(e.onceRules[:i], e.onceRules[i+1:]...)
			return true, nil
		}
	}

	next := *cur
	removed := false
	next.grants, removed = removeMatchingRule(cur.grants, "session", "allow", key, normKey)
	removedGrant = removed
	if !removed {
		next.allows, removed = removeMatchingRule(cur.allows, "session", "allow", key, normKey)
	}
	if !removed {
		next.denies, removed = removeMatchingRule(cur.denies, "session", "deny", key, normKey)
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

func removeMatchingRule(list []rule, layer, action, key, normKey string) ([]rule, bool) {
	for i, r := range list {
		if ruleMatchesKey(r, layer, action, key, normKey) {
			out := make([]rule, 0, len(list)-1)
			out = append(out, list[:i]...)
			out = append(out, list[i+1:]...)
			return out, true
		}
	}
	return list, false
}

func ruleMatchesKey(r rule, layer, action, key, normKey string) bool {
	if ruleID(layer, action, r.Raw) == key {
		return true
	}
	if normalizeRuleTarget(r.Raw) == normKey {
		return true
	}
	return !r.IsHTTPScoped() && canonicalRuleTarget(r) == normKey
}

// SnapshotRules returns the effective network rules in evaluation order, each
// with a stable rule ID and layer name.
func (e *Engine) SnapshotRules() []api.PolicyRule {
	e.mu.Lock()
	s := e.snap.Load()
	onceCopy := append([]onceRule(nil), e.onceRules...)
	e.mu.Unlock()

	out := make([]api.PolicyRule, 0, len(s.locks)+len(s.denies)+len(s.gatewayHosts)+len(s.allows)+len(s.grants)+len(onceCopy)+len(s.agentRules)+len(s.presetList))
	now := e.now()
	addList := func(list []rule, action, layer string, removable bool) {
		for _, r := range list {
			if !r.IsActive(now) {
				continue
			}
			var exp *time.Time
			if !r.ExpiresAt.IsZero() {
				t := r.ExpiresAt
				exp = &t
			}
			out = append(out, api.PolicyRule{
				ID:        ruleID(layer, action, r.Raw),
				Action:    action,
				Door:      api.DefaultPolicyDoor,
				Target:    r.Raw,
				Layer:     layer,
				ExpiresAt: exp,
				Removable: removable,
			})
		}
	}
	addList(s.locks, "deny", "lock", false)
	addList(s.denies, "deny", "session", true)
	out = appendGatewaySnapshotRules(out, s.gatewayHosts)
	for _, or := range onceCopy {
		if or.remaining <= 0 {
			continue
		}
		out = append(out, api.PolicyRule{
			ID:        or.id,
			Action:    "allow",
			Door:      api.DefaultPolicyDoor,
			Target:    or.rule.Raw,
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
	out = appendModelToolSnapshotRules(out, s.modelTools)
	if s.agent != "" {
		addList(directAgentRules(s), "allow", "agent:"+s.agent, false)
	}
	addList(s.presetList, "allow", "preset:"+string(s.preset), false)
	return out
}

func appendGatewaySnapshotRules(out []api.PolicyRule, hosts map[string]struct{}) []api.PolicyRule {
	if len(hosts) == 0 {
		return out
	}
	gw := make([]string, 0, len(hosts))
	for h := range hosts {
		gw = append(gw, h)
	}
	slices.Sort(gw)
	for _, h := range gw {
		out = append(out, api.PolicyRule{
			ID:        ruleID("built-in:gateway", "deny", h),
			Action:    "deny",
			Door:      api.DefaultPolicyDoor,
			Target:    h,
			Layer:     "built-in:gateway",
			Removable: false,
		})
	}
	return out
}

func appendModelToolSnapshotRules(out []api.PolicyRule, modelTools map[string]map[string]bool) []api.PolicyRule {
	if len(modelTools) == 0 {
		return out
	}
	hosts := make([]string, 0, len(modelTools))
	for h := range modelTools {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	for _, h := range hosts {
		tools := sortedToolGrants(modelTools[h])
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
	return out
}

func directAgentRules(s *policySnapshot) []rule {
	out := make([]rule, 0, len(s.agentRules))
	for _, r := range s.agentRules {
		if r.Kind == ruleExactHost && s.isGatewayHost(r.Host) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// normalizeRuleTarget returns one canonical target string that normalises the
// HTTP method to uppercase and host/IP to lowercase while preserving HTTP path
// case, matching grant.CheckHost and grant.RuleID.
func normalizeRuleTarget(target string) string {
	trimmed := strings.TrimSpace(target)
	if chk, err := grant.CheckHost(trimmed, true, false); err == nil {
		return chk.Canonical
	}
	return trimmed
}

// ruleID computes the deterministic rule identifier of spec 8.2 via grant.RuleID.
func ruleID(layer, action, target string) string {
	kind, name, _ := strings.Cut(layer, ":")
	return grant.RuleID(api.LayerKind(kind), name, action, api.DefaultPolicyDoor, normalizeRuleTarget(target), "")
}

func canonicalRuleTarget(r rule) string {
	if r.Kind == ruleExactHost && r.Port == 443 {
		return r.Host
	}
	if r.Kind == ruleExactHost && r.Port > 0 {
		return net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
	}
	return r.Raw
}

func formatHostPortTarget(host string, port int) string {
	if port == 0 || port == 443 {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

type lockRuleKey struct {
	kind   grant.NetRuleKind
	host   string
	prefix netip.Prefix
	port   int
	method string
	path   string
}

func keyForRule(r rule) lockRuleKey {
	return lockRuleKey{
		kind:   r.Kind,
		host:   r.Host,
		prefix: r.Prefix,
		port:   r.Port,
		method: r.Method,
		path:   r.Path,
	}
}

func mergeLocks(prev, next []rule) []rule {
	seen := make(map[lockRuleKey]struct{}, len(prev)+len(next))
	merged := make([]rule, 0, len(prev)+len(next))
	for _, list := range [][]rule{prev, next} {
		for _, r := range list {
			k := keyForRule(r)
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			merged = append(merged, r)
		}
	}
	return merged
}
