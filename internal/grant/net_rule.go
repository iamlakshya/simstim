package grant

import (
	"net/netip"
	"strings"
	"time"
)

// NetRuleKind identifies how a compiled NetRule matches destinations.
type NetRuleKind int

const (
	// NetRuleExactHost matches one exact normalized hostname.
	NetRuleExactHost NetRuleKind = iota
	// NetRuleWildcardHost matches subdomains of Host (never the apex).
	NetRuleWildcardHost
	// NetRulePrefix matches an IP address or CIDR prefix.
	NetRulePrefix
)

// NetRule is one compiled network policy rule shared by internal/egress and
// policy check (decision 0064: one source of truth).
type NetRule struct {
	Raw        string
	ID         string
	Layer      string // optional originating layer label (e.g. "all", "host:box", "lock:all")
	LayerRank  int    // optional precedence rank from LayerOrder
	Kind       NetRuleKind
	Host       string       // normalized lowercase host or suffix (without "*.")
	Prefix     netip.Prefix // set when Kind == NetRulePrefix
	Port       int          // 0 means any port
	Method     string       // empty means any HTTP method; uppercase when set
	Path       string       // empty means any path; starts with "/" when set
	ExplicitIP bool         // true when target named an IP or CIDR explicitly
	ExpiresAt  time.Time    // non-zero for live --for timed grants
}

// IsActive reports whether r is not expired at now.
func (r NetRule) IsActive(now time.Time) bool {
	return r.ExpiresAt.IsZero() || now.Before(r.ExpiresAt)
}

// IsHTTPScoped reports whether r restricts an HTTP method or path.
func (r NetRule) IsHTTPScoped() bool {
	return r.Method != "" || r.Path != ""
}

// MatchesHost reports whether r matches normalized host (ignoring port/method/path).
func (r NetRule) MatchesHost(host string) bool {
	if r.Kind == NetRulePrefix {
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		return r.Prefix.Contains(addr.WithZone("").Unmap())
	}
	if r.Kind == NetRuleExactHost {
		return host == r.Host
	}
	// Wildcard "*.example.com" matches subdomains such as "a.example.com" and
	// "a.b.example.com", never the apex "example.com".
	return len(host) > len(r.Host)+1 &&
		strings.HasSuffix(host, r.Host) &&
		host[len(host)-len(r.Host)-1] == '.'
}

// MatchesPrefix reports whether r covers target prefix pfx. For denies, any
// overlap matches; for allows, r's prefix must enclose pfx.
func (r NetRule) MatchesPrefix(pfx netip.Prefix, port int, isDeny bool) bool {
	if r.Kind != NetRulePrefix {
		return false
	}
	if r.Port != 0 && port != 0 && r.Port != port {
		return false
	}
	norm := normalizePrefix(pfx)
	if isDeny {
		return r.Prefix.Overlaps(norm)
	}
	return r.Prefix.Contains(norm.Addr()) && r.Prefix.Bits() <= norm.Bits()
}

// Matches reports whether r matches normalized host and port.
func (r NetRule) Matches(host string, port int) bool {
	if r.Port != 0 && r.Port != port {
		return false
	}
	return r.MatchesHost(host)
}

// MatchesHTTP reports whether r matches host, port, HTTP method and canonical path.
func (r NetRule) MatchesHTTP(host string, port int, method, canonPath string) bool {
	if !r.Matches(host, port) {
		return false
	}
	if r.Method != "" && !strings.EqualFold(r.Method, method) {
		return false
	}
	if r.Path != "" && !MatchPathPattern(r.Path, canonPath) {
		return false
	}
	return true
}

// MatchesAnyNetLock reports whether candidate overlaps any lock rule in locks.
func MatchesAnyNetLock(locks []NetRule, candidate NetRule) (bool, string) {
	for _, l := range locks {
		if l.Port != 0 && candidate.Port != 0 && l.Port != candidate.Port {
			continue
		}
		if !netRuleHostsOverlap(l, candidate) {
			continue
		}
		if !l.IsHTTPScoped() || !candidate.IsHTTPScoped() {
			return true, l.Raw
		}
		if l.Method != "" && candidate.Method != "" && !strings.EqualFold(l.Method, candidate.Method) {
			continue
		}
		if l.Path == "" || candidate.Path == "" || pathPatternsOverlap(l.Path, candidate.Path) {
			return true, l.Raw
		}
	}
	return false, ""
}

func netRuleHostsOverlap(l, candidate NetRule) bool {
	switch {
	case l.Kind == NetRulePrefix && candidate.Kind == NetRulePrefix:
		return l.Prefix.Overlaps(candidate.Prefix)
	case l.Kind == NetRuleWildcardHost && candidate.Kind == NetRuleWildcardHost:
		return l.Host == candidate.Host ||
			strings.HasSuffix(candidate.Host, "."+l.Host) ||
			strings.HasSuffix(l.Host, "."+candidate.Host)
	case candidate.Kind == NetRuleExactHost && l.MatchesHost(candidate.Host):
		return true
	case l.Kind == NetRuleExactHost && candidate.MatchesHost(l.Host):
		return true
	default:
		return false
	}
}

// ParseNetRule parses raw as an allow (isDeny == false) or deny (isDeny == true)
// network rule using the unified network target parser.
func ParseNetRule(raw string, isDeny bool) (NetRule, error) {
	parsed, te := parseNetTarget(raw, parseTargetOptions{isDeny: isDeny})
	if te != nil {
		return NetRule{}, te
	}
	if parsed.Kind == NetRulePrefix {
		return NetRule{
			Raw:        parsed.Raw,
			Kind:       NetRulePrefix,
			Prefix:     parsed.Prefix,
			Port:       parsed.Port,
			Method:     parsed.Method,
			Path:       parsed.Path,
			ExplicitIP: true,
		}, nil
	}
	return NetRule{
		Raw:    parsed.Raw,
		Kind:   parsed.Kind,
		Host:   parsed.Host,
		Port:   parsed.Port,
		Method: parsed.Method,
		Path:   parsed.Path,
	}, nil
}
