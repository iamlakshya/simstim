package grant

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/idna"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// TargetError carries a structured isolation spec 9.3 error code, message and
// Try hint for invalid or refused policy targets.
type TargetError struct {
	Code    string
	Message string
	Hint    string
}

func (e *TargetError) Error() string {
	if e.Hint != "" {
		return e.Message + ". Try: " + e.Hint
	}
	return e.Message
}

// HostCheckResult is the parsed and validated representation of a network
// target checked by CheckHost.
type HostCheckResult struct {
	Canonical string       // normalised target string
	Method    string       // optional HTTP method (GET, POST, ...)
	Host      string       // normalised host, wildcard suffix (with "*."), or IP/CIDR
	Port      int          // 0 when unspecified on deny, 443 when unspecified on allow
	HasPort   bool         // true when the user wrote an explicit :port
	Path      string       // optional canonical path pattern
	Wildcard  bool         // true for "*.example.com"
	Prefix    netip.Prefix // valid when IsIP is true
	IsIP      bool         // true for IP literal or CIDR
	Private   bool         // true for RFC 1918 / private IP or CIDR
	ASCIIHost string       // punycode form when input contained non-ASCII labels
}

// CheckDoor reports whether door is one of the eight policy doors (spec 7).
func CheckDoor(door string) bool {
	for _, d := range api.ValidDoors {
		if d == door {
			return true
		}
	}
	return false
}

// CheckHost validates a network policy target (host, host:port, wildcard,
// IP/CIDR, or "METHOD host/path") per isolation spec 7.2 and 9.3.
// RFC 1918 addresses (in 10/8, 172.16/12 or 192.168/16) pass CheckHost with
// Private=true; callers enforce host-trust gating via CheckHostGrantGate.
func CheckHost(raw string, isDeny, allowIDN bool) (HostCheckResult, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return HostCheckResult{}, &TargetError{
			Code:    "bad_rule",
			Message: "network target is empty",
			Hint:    "Pass a host such as api.example.com or 203.0.113.7:5432.",
		}
	}

	method, rest, err := splitMethod(s)
	if err != nil {
		return HostCheckResult{}, err
	}
	targetPart, pathPart, err := splitPath(rest)
	if err != nil {
		return HostCheckResult{}, err
	}
	hostPart, port, hasPort, err := splitRuleHostPort(targetPart, isDeny)
	if err != nil {
		return HostCheckResult{}, err
	}

	// IP address or CIDR prefix (including RFC 1918 LAN targets).
	if pfx, ok, err := parseIPOrCIDR(hostPart); err != nil {
		return HostCheckResult{}, err
	} else if ok {
		return HostCheckResult{
			Canonical: s,
			Method:    method,
			Host:      hostPart,
			Port:      port,
			HasPort:   hasPort,
			Path:      pathPart,
			Prefix:    pfx,
			IsIP:      true,
			Private:   isPrivatePrefix(pfx),
		}, nil
	}

	wildcard := false
	rawHost := hostPart
	if strings.HasPrefix(rawHost, "*.") {
		wildcard = true
		rawHost = rawHost[2:]
	}

	// Detect non-ASCII / internationalised domain names (spec 9.3 grant_idn).
	asciiHost := rawHost
	if hasNonASCII(rawHost) {
		conv, ierr := idna.Lookup.ToASCII(strings.TrimSuffix(rawHost, "."))
		if ierr != nil || conv == "" {
			return HostCheckResult{}, &TargetError{
				Code:    "bad_rule",
				Message: fmt.Sprintf("%q is not a valid internationalised domain name", rawHost),
				Hint:    "Pass a valid DNS host name.",
			}
		}
		if !allowIDN {
			return HostCheckResult{}, &TargetError{
				Code:    "grant_idn",
				Message: fmt.Sprintf("%s holds characters that are not Latin; its ASCII form is %s", rawHost, conv),
				Hint:    "Type the name as you mean it, with --idn.",
			}
		}
		asciiHost = conv
	}

	norm, err := normalizeHostName(asciiHost)
	if err != nil {
		return HostCheckResult{}, err
	}
	if wildcard {
		if _, ipErr := netip.ParseAddr(norm); ipErr == nil {
			return HostCheckResult{}, &TargetError{
				Code:    "bad_rule",
				Message: fmt.Sprintf("wildcard %q cannot match an IP address", raw),
				Hint:    "Use a CIDR prefix instead, such as 203.0.113.0/24.",
			}
		}
		if !isDeny && isPublicSuffix(norm) {
			return HostCheckResult{}, &TargetError{
				Code:    "grant_wildcard",
				Message: "*." + norm + " covers sites of many owners",
				Hint:    "Grant the one host you need, such as myapp." + norm + ".",
			}
		}
		norm = "*." + norm
	}

	return HostCheckResult{
		Canonical: formatCanonicalTarget(method, norm, port, hasPort, pathPart),
		Method:    method,
		Host:      norm,
		Port:      port,
		HasPort:   hasPort,
		Path:      pathPart,
		Wildcard:  wildcard,
		ASCIIHost: asciiHost,
	}, nil
}

// CheckHostGrantGate enforces the host-trust gate for private/RFC 1918 network
// targets (isolation spec 8.2 rule 7, 14.8.2, P1.12 acceptance): an RFC 1918
// address passes CheckHost, and the grant gate allows it on an own
// (trusted=true) host only.
func CheckHostGrantGate(res HostCheckResult, trustedHost bool) error {
	if !res.Private {
		return nil
	}
	if trustedHost {
		return nil
	}
	return &TargetError{
		Code:    "grant_refused",
		Message: res.Canonical + " is a private LAN address, which only an own (trusted) host may reach",
		Hint:    "Mark the host trusted with `" + brand.Name + " host set <host> trusted=true` if you control root on it.",
	}
}

// CheckDoorTarget validates target for the named door.
func CheckDoorTarget(door, target string, isDeny, allowIDN bool) (HostCheckResult, error) {
	if door == "" {
		door = string(api.DoorNet)
	}
	if !CheckDoor(door) {
		return HostCheckResult{}, &TargetError{
			Code:    "bad_door",
			Message: fmt.Sprintf("unknown policy door %q", door),
			Hint:    "Use one of: " + strings.Join(api.ValidDoors, ", ") + ".",
		}
	}
	t := strings.TrimSpace(target)
	if t == "" {
		return HostCheckResult{}, &TargetError{
			Code:    "bad_rule",
			Message: door + " target is empty",
			Hint:    "Pass a non-empty target.",
		}
	}
	switch door {
	case string(api.DoorNet):
		return CheckHost(t, isDeny, allowIDN)
	case string(api.DoorPort):
		p, err := strconv.Atoi(t)
		if err != nil || p < 1 || p > 65535 {
			return HostCheckResult{}, &TargetError{
				Code:    "bad_rule",
				Message: fmt.Sprintf("port %q must be between 1 and 65535", t),
				Hint:    "Pass a TCP port number such as 3000.",
			}
		}
		return HostCheckResult{Canonical: strconv.Itoa(p), Port: p, HasPort: true}, nil
	case string(api.DoorPaste):
		if t != "media" && t != "images-and-pdf" && t != "any" {
			return HostCheckResult{}, &TargetError{
				Code:    "bad_rule",
				Message: fmt.Sprintf("paste mode %q must be media, images-and-pdf or any", t),
				Hint:    "Pass media or any.",
			}
		}
		return HostCheckResult{Canonical: t}, nil
	default:
		if strings.ContainsAny(t, "\r\n\x00") {
			return HostCheckResult{}, &TargetError{
				Code:    "bad_rule",
				Message: door + " target contains control characters",
				Hint:    "Pass a plain single-line target.",
			}
		}
		return HostCheckResult{Canonical: t}, nil
	}
}

func formatCanonicalTarget(method, host string, port int, hasPort bool, path string) string {
	var b strings.Builder
	if method != "" {
		b.WriteString(method)
		b.WriteByte(' ')
	}
	b.WriteString(host)
	if hasPort && port > 0 {
		fmt.Fprintf(&b, ":%d", port)
	}
	b.WriteString(path)
	return b.String()
}

func splitMethod(s string) (method, rest string, err error) {
	first, after, hasSpace := strings.Cut(s, " ")
	if !hasSpace {
		return "", s, nil
	}
	after = strings.TrimSpace(after)
	if after == "" || strings.ContainsAny(after, " \t") {
		return "", "", &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("invalid network rule %q", s),
			Hint:    `Use "METHOD host/path" such as "GET api.example.com/v1/*".`,
		}
	}
	m := strings.ToUpper(strings.TrimSpace(first))
	switch m {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return m, after, nil
	default:
		return "", "", &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("unsupported HTTP method %q in rule %q", first, s),
			Hint:    "Use GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS.",
		}
	}
}

func splitPath(s string) (target, pathPat string, err error) {
	slash := strings.IndexByte(s, '/')
	if slash < 0 {
		return s, "", nil
	}
	if isCIDRNotation(s) {
		return s, "", nil
	}
	left, right := s[:slash], s[slash:]
	if left == "" {
		return "", "", &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("missing host before path in rule %q", s),
			Hint:    "Name a host before the path, such as api.example.com" + right + ".",
		}
	}
	if strings.ContainsAny(right, "?#\\\r\n\x00") {
		return "", "", &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("invalid path pattern %q", right),
			Hint:    "Match canonical paths without query strings, fragments or control characters.",
		}
	}
	for seg := range strings.SplitSeq(right, "/") {
		if seg == "." || seg == ".." {
			return "", "", &TargetError{
				Code:    "bad_rule",
				Message: fmt.Sprintf("path pattern %q cannot contain '.' or '..'", right),
				Hint:    "Write a canonical path pattern.",
			}
		}
	}
	return left, right, nil
}

func isCIDRNotation(s string) bool {
	if strings.Count(s, "/") != 1 {
		return false
	}
	hostPart, _, _, err := splitRuleHostPort(s, true)
	if err != nil {
		return false
	}
	_, err = parseCIDRPrefix(hostPart)
	return err == nil
}

func splitRuleHostPort(s string, isDeny bool) (host string, port int, hasPort bool, err error) {
	defaultPort := 443
	if isDeny {
		defaultPort = 0
	}
	if strings.HasPrefix(s, "[") {
		if h, p, serr := net.SplitHostPort(s); serr == nil {
			pn, perr := parseTCPPort(p)
			return h, pn, true, perr
		}
		if strings.HasSuffix(s, "]") {
			return s[1 : len(s)-1], defaultPort, false, nil
		}
		return "", 0, false, &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("invalid IPv6 target %q", s),
			Hint:    "Wrap IPv6 addresses in brackets, such as [2001:db8::1]:443.",
		}
	}
	if strings.Count(s, ":") > 1 {
		return s, defaultPort, false, nil
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		pn, perr := parseTCPPort(s[i+1:])
		if perr != nil {
			return "", 0, false, perr
		}
		return s[:i], pn, true, nil
	}
	return s, defaultPort, false, nil
}

func parseTCPPort(s string) (int, error) {
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("port %q must be between 1 and 65535", s),
			Hint:    "Pass a valid TCP port.",
		}
	}
	return p, nil
}

func parseIPOrCIDR(s string) (netip.Prefix, bool, error) {
	if strings.ContainsRune(s, '/') {
		pfx, err := parseCIDRPrefix(s)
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

func parseCIDRPrefix(s string) (netip.Prefix, error) {
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx.Masked(), nil
	}
	// Accept short IPv4 CIDR forms such as "10/8" or "192.168/16".
	ipPart, bitsStr, ok := strings.Cut(s, "/")
	if !ok || strings.Contains(ipPart, ":") {
		return netip.Prefix{}, &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("invalid CIDR prefix %q", s),
			Hint:    "Use CIDR notation such as 203.0.113.0/24.",
		}
	}
	octets := strings.Split(ipPart, ".")
	if len(octets) < 1 || len(octets) > 4 {
		return netip.Prefix{}, &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("invalid CIDR prefix %q", s),
			Hint:    "Use CIDR notation such as 203.0.113.0/24.",
		}
	}
	for len(octets) < 4 {
		octets = append(octets, "0")
	}
	pfx, err := netip.ParsePrefix(strings.Join(octets, ".") + "/" + bitsStr)
	if err != nil {
		return netip.Prefix{}, &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("invalid CIDR prefix %q", s),
			Hint:    "Use CIDR notation such as 203.0.113.0/24.",
		}
	}
	return pfx.Masked(), nil
}

var privatePrefixes = []netip.Prefix{
	netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 0}), 8),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16, 0, 0}), 12),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, 0, 0}), 16),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, 0}), 10),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{127, 0, 0, 0}), 8),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{169, 254, 0, 0}), 16),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func isPrivatePrefix(pfx netip.Prefix) bool {
	addr := pfx.Addr().Unmap()
	norm := netip.PrefixFrom(addr, pfx.Bits())
	for _, priv := range privatePrefixes {
		if priv.Overlaps(norm) {
			return true
		}
	}
	return false
}

func isPublicSuffix(domain string) bool {
	return IsSharedSuffix(domain)
}

func normalizeHostName(raw string) (string, error) {
	s := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if s == "" || len(s) > 253 {
		return "", &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("invalid host name %q", raw),
			Hint:    "Pass a valid DNS host name such as api.example.com.",
		}
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", &TargetError{
				Code:    "bad_rule",
				Message: fmt.Sprintf("invalid host name %q", raw),
				Hint:    "Pass a valid DNS host name such as api.example.com.",
			}
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", &TargetError{
					Code:    "bad_rule",
					Message: fmt.Sprintf("invalid host name %q", raw),
					Hint:    "Pass a valid DNS host name such as api.example.com.",
				}
			}
		}
	}
	return s, nil
}

// IsTargetError reports whether err is a *TargetError and returns it.
func IsTargetError(err error) (*TargetError, bool) {
	var te *TargetError
	if errors.As(err, &te) {
		return te, true
	}
	return nil, false
}
