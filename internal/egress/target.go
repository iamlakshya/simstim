package egress

import (
	"fmt"
	"net"

	"github.com/iamlakshya/simstim/internal/grant"
)

const (
	ruleExactHost = grant.NetRuleExactHost
)

type rule = grant.NetRule

func matchWholeHostRule(rules []rule, host string, port int) (rule, bool) {
	for _, r := range rules {
		if !r.IsHTTPScoped() && r.Matches(host, port) {
			return r, true
		}
	}
	return rule{}, false
}

func matchHTTPRule(rules []rule, host string, port int, method, canonPath string) (rule, bool) {
	for _, r := range rules {
		if r.MatchesHTTP(host, port, method, canonPath) {
			return r, true
		}
	}
	return rule{}, false
}

func matchScopedHTTPRule(rules []rule, host string, port int, method, canonPath string) (rule, bool) {
	for _, r := range rules {
		if r.IsHTTPScoped() && r.MatchesHTTP(host, port, method, canonPath) {
			return r, true
		}
	}
	return rule{}, false
}

func matchHostAny(rules []rule, host string) bool {
	for _, r := range rules {
		if r.MatchesHost(host) {
			return true
		}
	}
	return false
}

func matchHostOnlyDeny(rules []rule, host string) (rule, bool) {
	for _, r := range rules {
		if r.Port == 0 && !r.IsHTTPScoped() && r.MatchesHost(host) {
			return r, true
		}
	}
	return rule{}, false
}

func matchesAnyLock(locks []rule, candidate rule) (bool, string) {
	return grant.MatchesAnyNetLock(locks, candidate)
}

func parseRules(raw []string, isDeny bool) ([]rule, error) {
	out := make([]rule, 0, len(raw))
	for _, item := range raw {
		r, err := parseRule(item, isDeny)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func parseRule(raw string, isDeny bool) (rule, error) {
	return grant.ParseNetRule(raw, isDeny)
}

func matchPathPattern(pattern, canonPath string) bool {
	return grant.MatchPathPattern(pattern, canonPath)
}

func validatePathPattern(pat string) error {
	return grant.ValidatePathPattern(pat)
}

func normalizeHost(raw string) (string, error) {
	return grant.NormalizeNetHost(raw)
}

func parsePort(s string) (int, error) {
	r, err := grant.ParseNetRule("example.com:"+s, false)
	if err != nil {
		return 0, err
	}
	return r.Port, nil
}

func parseConnectAuthority(authority string) (string, int, error) {
	h, p, err := net.SplitHostPort(authority)
	if err != nil {
		return "", 0, fmt.Errorf("egress: CONNECT target %q must be host:port. Try: pass host:port", authority)
	}
	port, err := parsePort(p)
	if err != nil {
		return "", 0, err
	}
	norm, err := normalizeHost(h)
	if err != nil {
		return "", 0, err
	}
	return norm, port, nil
}

func parseURLHostPort(hostport, scheme string) (string, int, error) {
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		port, err := parsePort(p)
		if err != nil {
			return "", 0, err
		}
		norm, err := normalizeHost(h)
		return norm, port, err
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	norm, err := normalizeHost(hostport)
	return norm, port, err
}
