package grant

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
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
// network rule using the egress engine's exact grammar.
func ParseNetRule(raw string, isDeny bool) (NetRule, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return NetRule{}, errors.New("empty network rule. Try: pass a host such as api.example.com")
	}
	method, rest, err := splitNetRuleMethod(s)
	if err != nil {
		return NetRule{}, err
	}
	targetPart, pathPart, err := splitNetRulePath(rest)
	if err != nil {
		return NetRule{}, err
	}
	hostPart, port, err := splitNetTargetHostPort(targetPart, isDeny)
	if err != nil {
		return NetRule{}, err
	}
	if pfx, ok, err := parseNetIPOrCIDR(hostPart); err != nil {
		return NetRule{}, err
	} else if ok {
		return NetRule{Raw: s, Kind: NetRulePrefix, Prefix: pfx, Port: port, Method: method, Path: pathPart, ExplicitIP: true}, nil
	}
	if strings.HasPrefix(hostPart, "*.") {
		return parseWildcardNetRule(raw, s, hostPart[2:], port, method, pathPart, isDeny)
	}
	host, err := NormalizeNetHost(hostPart)
	if err != nil {
		return NetRule{}, fmt.Errorf("invalid host %q: %w", raw, err)
	}
	return NetRule{Raw: s, Kind: NetRuleExactHost, Host: host, Port: port, Method: method, Path: pathPart}, nil
}

func parseWildcardNetRule(raw, trimmed, rawSuffix string, port int, method, pathPart string, isDeny bool) (NetRule, error) {
	suffix, err := NormalizeNetHost(rawSuffix)
	if err != nil {
		return NetRule{}, fmt.Errorf("invalid wildcard host %q: %w", raw, err)
	}
	if _, ipErr := netip.ParseAddr(suffix); ipErr == nil {
		return NetRule{}, fmt.Errorf("wildcard %q cannot match an IP address. Try: use a CIDR prefix instead", raw)
	}
	if !isDeny && IsSharedSuffix(suffix) {
		return NetRule{}, fmt.Errorf("wildcard %q is too broad (public or shared suffix). Try: name a more specific domain", raw)
	}
	return NetRule{Raw: trimmed, Kind: NetRuleWildcardHost, Host: suffix, Port: port, Method: method, Path: pathPart}, nil
}

func splitNetRuleMethod(s string) (method, rest string, err error) {
	first, after, hasSpace := strings.Cut(s, " ")
	if !hasSpace {
		return "", s, nil
	}
	after = strings.TrimSpace(after)
	if after == "" || strings.ContainsAny(after, " \t") {
		return "", "", fmt.Errorf("invalid network rule %q. Try: use \"METHOD host/path\" such as \"GET api.example.com/v1/*\"", s)
	}
	m := strings.ToUpper(strings.TrimSpace(first))
	switch m {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return m, after, nil
	default:
		return "", "", fmt.Errorf("unsupported HTTP method %q in rule %q. Try: use GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS", first, s)
	}
}

func splitNetRulePath(s string) (target, pathPat string, err error) {
	slash := strings.IndexByte(s, '/')
	if slash < 0 {
		return s, "", nil
	}
	if isNetCIDRTarget(s) {
		return s, "", nil
	}
	left, right := s[:slash], s[slash:]
	if left == "" {
		return "", "", fmt.Errorf("missing host before path in rule %q. Try: name a host before the path, such as api.example.com%s", s, right)
	}
	if err := ValidatePathPattern(right); err != nil {
		return "", "", fmt.Errorf("invalid path pattern %q in rule %q: %w", right, s, err)
	}
	return left, right, nil
}

func isNetCIDRTarget(s string) bool {
	if strings.Count(s, "/") != 1 {
		return false
	}
	hostPart, _, err := splitNetTargetHostPort(s, true)
	if err != nil {
		return false
	}
	_, err = ParseCIDR(hostPart)
	return err == nil
}

func splitNetTargetHostPort(s string, isDeny bool) (string, int, error) {
	defaultPort := 443
	if isDeny {
		defaultPort = 0
	}
	if strings.HasPrefix(s, "[") {
		if h, p, err := net.SplitHostPort(s); err == nil {
			port, err := parseNetPort(p)
			return h, port, err
		}
		if strings.HasSuffix(s, "]") {
			return s[1 : len(s)-1], defaultPort, nil
		}
		return "", 0, fmt.Errorf("invalid IPv6 target %q. Try: wrap IPv6 addresses in brackets, such as [2001:db8::1]:443", s)
	}
	if strings.Count(s, ":") > 1 {
		return s, defaultPort, nil
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		port, err := parseNetPort(s[i+1:])
		if err != nil {
			return "", 0, fmt.Errorf("invalid port in %q: %w", s, err)
		}
		return s[:i], port, nil
	}
	return s, defaultPort, nil
}

func parseNetPort(s string) (int, error) {
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("port %q must be between 1 and 65535. Try: pass a valid TCP port", s)
	}
	return p, nil
}

func parseNetIPOrCIDR(s string) (netip.Prefix, bool, error) {
	if strings.ContainsRune(s, '/') {
		pfx, err := ParseCIDR(s)
		if err != nil {
			return netip.Prefix{}, false, err
		}
		return pfx, true, nil
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		clean := addr.WithZone("").Unmap()
		return netip.PrefixFrom(clean, clean.BitLen()), true, nil
	}
	return netip.Prefix{}, false, nil
}

// NormalizeNetHost normalizes a DNS hostname or IP literal (unwrapping
// brackets and unmapping IPv4-in-IPv6 addresses).
func NormalizeNetHost(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.WithZone("").Unmap().String(), nil
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" || len(s) > 253 {
		return "", fmt.Errorf("invalid host name %q. Try: use a valid DNS host name", raw)
	}
	for label := range strings.SplitSeq(s, ".") {
		if !validNetLabel(label) {
			return "", fmt.Errorf("invalid host name %q. Try: use a valid DNS host name", raw)
		}
	}
	return s, nil
}

func validNetLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}
