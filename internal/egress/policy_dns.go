package egress

import (
	"net/netip"
	"time"
)

// AllowExplicitIP reports whether addr was explicitly granted by IP or CIDR in
// the session policy (including active --once rules) and is not denied by a
// lock or deny rule.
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
	now := e.now()
	for _, list := range [][]rule{s.allows, s.grants, e.activeOnceRules()} {
		for _, r := range list {
			if r.ExplicitIP && r.IsActive(now) && r.Matches(host, port) {
				return true
			}
		}
	}
	return false
}

// AllowExplicitIPAnyPort reports whether addr was explicitly granted by IP or
// CIDR on any port in the session policy (including active --once rules) and is
// not denied by a host-wide lock or deny rule. Used by DNS resolution, which
// carries no destination port.
func (e *Engine) AllowExplicitIPAnyPort(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	host := addr.WithZone("").Unmap().String()
	s := e.snap.Load()
	if _, ok := matchHostOnlyDeny(s.locks, host); ok {
		return false
	}
	if _, ok := matchHostOnlyDeny(s.denies, host); ok {
		return false
	}
	now := e.now()
	for _, list := range [][]rule{s.allows, s.grants, e.activeOnceRules()} {
		for _, r := range list {
			if !r.ExplicitIP || !r.IsActive(now) || !r.MatchesHost(host) {
				continue
			}
			if r.Port != 0 {
				if _, denied := matchWholeHostRule(s.locks, host, r.Port); denied {
					continue
				}
				if _, denied := matchWholeHostRule(s.denies, host, r.Port); denied {
					continue
				}
			}
			return true
		}
	}
	return false
}

// DenyResolvedIPAnyPort reports whether addr matches any host-wide lock or
// explicit deny rule in the session policy (for port-less DNS checks).
func (e *Engine) DenyResolvedIPAnyPort(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	host := addr.WithZone("").Unmap().String()
	s := e.snap.Load()
	if _, ok := matchHostOnlyDeny(s.locks, host); ok {
		return true
	}
	if _, ok := matchHostOnlyDeny(s.denies, host); ok {
		return true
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

func matchActiveAllowedHost(s *policySnapshot, list []rule, host string, now time.Time) (rule, bool) {
	for _, r := range list {
		if !r.IsActive(now) || !r.MatchesHost(host) {
			continue
		}
		port := r.Port
		if port == 0 {
			port = 443
		}
		if _, denied := matchWholeHostRule(s.locks, host, port); denied {
			continue
		}
		if _, denied := matchWholeHostRule(s.denies, host, port); denied {
			continue
		}
		return r, true
	}
	return rule{}, false
}

// DecideDNS reports whether DNS resolution is permitted for host.
// Denied and unknown (when unknown=deny) names return ActionDeny so no query
// leaves the host.
func (e *Engine) DecideDNS(rawHost string) Decision {
	host, err := normalizeHost(rawHost)
	if err != nil {
		return Decision{Action: ActionDeny, Rule: "invalid", Why: err.Error()}
	}
	s := e.snap.Load()
	if r, ok := matchHostOnlyDeny(s.locks, host); ok {
		return Decision{Action: ActionDeny, Rule: "lock:" + r.Raw, Why: "denied by lock"}
	}
	if r, ok := matchHostOnlyDeny(s.denies, host); ok {
		return Decision{Action: ActionDeny, Rule: "deny:" + r.Raw, Why: "denied by policy"}
	}
	if s.isGatewayHost(host) {
		return Decision{Action: ActionDeny, Rule: "gateway:" + host, Why: "model host uses gateway route"}
	}
	now := e.now()
	if r, ok := matchActiveAllowedHost(s, s.allows, host, now); ok {
		return Decision{Action: ActionAllow, Rule: "allow:" + r.Raw}
	}
	if r, ok := matchActiveAllowedHost(s, s.grants, host, now); ok {
		return Decision{Action: ActionAllow, Rule: "grant:" + r.Raw}
	}
	if _, ok := matchActiveAllowedHost(s, s.agentRules, host, now); ok {
		return Decision{Action: ActionAllow, Rule: "agent:" + s.agent}
	}
	if s.preset == PresetOpen {
		return Decision{Action: ActionAllow, Rule: "preset:open"}
	}
	if _, ok := matchActiveAllowedHost(s, s.presetList, host, now); ok {
		return Decision{Action: ActionAllow, Rule: "preset:" + string(s.preset)}
	}
	if pg, ok := s.matchPushHost(host); ok {
		return Decision{Action: ActionAllow, Rule: "push:" + pg.canonical}
	}
	if r, ok := matchActiveAllowedHost(s, e.activeOnceRules(), host, now); ok {
		return Decision{Action: ActionAllow, Rule: "once:" + r.Raw}
	}
	if s.unknown == UnknownAllow {
		return Decision{Action: ActionAllow, Rule: "unknown:allow"}
	}
	if s.unknown == UnknownAsk {
		return Decision{Action: ActionDeny, Rule: "unknown:ask", Why: "unknown host requires approval"}
	}
	if s.unknown == UnknownClassify {
		return Decision{Action: ActionDeny, Rule: "unknown:classify", Why: "unknown host requires classification"}
	}
	return Decision{Action: ActionDeny, Rule: "unknown:deny", Why: "not allowed by policy"}
}
