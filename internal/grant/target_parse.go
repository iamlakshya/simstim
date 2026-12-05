package grant

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

type parsedNetTarget struct {
	Raw       string
	Canonical string
	Method    string
	Kind      NetRuleKind
	Host      string       // normalized lowercase ASCII host, wildcard suffix (without "*."), or IP/CIDR
	Prefix    netip.Prefix // valid when Kind == NetRulePrefix
	Port      int          // explicit port, or default port (0 for deny, 443 for allow)
	HasPort   bool
	Path      string
	ASCIIHost string
}

type parseTargetOptions struct {
	isDeny   bool
	allowIDN bool
}

// parseNetTarget is the single network target parser shared by CheckTarget,
// CheckHost and ParseNetRule (decision 0064). It parses
// "[METHOD ]host[:port][/path]", "*.domain[:port][/path]", "IP[:port][/path]"
// and "CIDR[:port][/path]", enforcing IDNA and Public Suffix List wildcard
// rules consistently across every entry point.
func parseNetTarget(raw string, opts parseTargetOptions) (parsedNetTarget, *TargetError) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return parsedNetTarget{}, &TargetError{
			Code:    "bad_rule",
			Message: "network target is empty",
			Hint:    "Pass a host such as api.example.com or 203.0.113.7:5432.",
		}
	}
	method, rest, te := splitMethod(s)
	if te != nil {
		return parsedNetTarget{}, te
	}
	if strings.Contains(rest, "://") {
		return parsedNetTarget{}, &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("%q must be a host name, not a URL with a scheme", s),
			Hint:    "Drop the scheme and pass a host such as api.example.com or GET api.example.com/v1/*.",
		}
	}
	targetPart, pathPart, te := splitPath(rest)
	if te != nil {
		return parsedNetTarget{}, te
	}
	hostPart, port, hasPort, te := splitRuleHostPort(targetPart, opts.isDeny)
	if te != nil {
		return parsedNetTarget{}, te
	}

	if pfx, ok, te := parseIPOrCIDR(hostPart); te != nil {
		return parsedNetTarget{}, te
	} else if ok {
		return buildIPTarget(s, method, hostPart, pfx, port, hasPort, pathPart), nil
	}

	return parseHostNameTarget(raw, s, method, hostPart, port, hasPort, pathPart, opts)
}

func buildIPTarget(trimmed, method, hostPart string, pfx netip.Prefix, port int, hasPort bool, pathPart string) parsedNetTarget {
	normPfx := normalizePrefix(pfx)
	var host, canonHost string
	if strings.ContainsRune(hostPart, '/') {
		host = normPfx.String()
		canonHost = host
	} else {
		host = normPfx.Addr().String()
		canonHost = host
	}
	if hasPort && strings.ContainsRune(canonHost, ':') {
		canonHost = "[" + canonHost + "]"
	}
	return parsedNetTarget{
		Raw:       trimmed,
		Canonical: formatCanonicalTarget(method, canonHost, port, hasPort, pathPart),
		Method:    method,
		Kind:      NetRulePrefix,
		Host:      host,
		Prefix:    normPfx,
		Port:      port,
		HasPort:   hasPort,
		Path:      pathPart,
	}
}

func parseHostNameTarget(raw, trimmed, method, hostPart string, port int, hasPort bool, pathPart string, opts parseTargetOptions) (parsedNetTarget, *TargetError) {
	wildcard := false
	rawHost := hostPart
	if strings.HasPrefix(rawHost, "*.") {
		wildcard = true
		rawHost = rawHost[2:]
	}
	cleanRaw := strings.TrimSuffix(rawHost, ".")
	if cleanRaw == "" {
		return parsedNetTarget{}, &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("invalid host name %q", raw),
			Hint:    "Pass a valid DNS host name such as api.example.com.",
		}
	}

	nonASCII := hasNonASCII(cleanRaw)
	asciiHost := cleanRaw
	if nonASCII {
		conv, ierr := idna.Lookup.ToASCII(cleanRaw)
		if ierr != nil || conv == "" {
			return parsedNetTarget{}, &TargetError{
				Code:    "bad_rule",
				Message: fmt.Sprintf("%q is not a valid internationalised domain name", rawHost),
				Hint:    "Pass a valid DNS host name.",
			}
		}
		asciiHost = conv
	}

	norm, te := normalizeASCIIHost(asciiHost, raw)
	if te != nil {
		return parsedNetTarget{}, te
	}
	if !opts.isDeny && nonASCII && !opts.allowIDN {
		shownASCII := norm
		if wildcard {
			shownASCII = "*." + shownASCII
		}
		return parsedNetTarget{}, &TargetError{
			Code:    CodeIDN,
			Message: fmt.Sprintf("%s holds characters that are not Latin. Its ASCII form is %s", hostPart, shownASCII),
			Hint:    "Type the name as you mean it, with --idn.",
		}
	}

	kind := NetRuleExactHost
	canonHost := norm
	if wildcard {
		if _, ipErr := netip.ParseAddr(norm); ipErr == nil {
			return parsedNetTarget{}, &TargetError{
				Code:    "bad_rule",
				Message: fmt.Sprintf("wildcard %q cannot match an IP address", raw),
				Hint:    "Use a CIDR prefix instead, such as 203.0.113.0/24.",
			}
		}
		if !opts.isDeny && IsSharedSuffix(norm) {
			return parsedNetTarget{}, &TargetError{
				Code:    CodeWildcard,
				Message: "*." + norm + " covers sites of many owners",
				Hint:    "Grant the one host you need, such as myapp." + norm + ".",
			}
		}
		kind = NetRuleWildcardHost
		canonHost = "*." + norm
	}

	return parsedNetTarget{
		Raw:       trimmed,
		Canonical: formatCanonicalTarget(method, canonHost, port, hasPort, pathPart),
		Method:    method,
		Kind:      kind,
		Host:      norm,
		Port:      port,
		HasPort:   hasPort,
		Path:      pathPart,
		ASCIIHost: norm,
	}, nil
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

func splitMethod(s string) (method, rest string, te *TargetError) {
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

func splitPath(s string) (target, pathPat string, te *TargetError) {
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
	if err := ValidatePathPattern(right); err != nil {
		msg, hint := splitHintMessage(err.Error())
		return "", "", &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("invalid path pattern %q: %s", right, msg),
			Hint:    hint,
		}
	}
	return left, right, nil
}

func splitHintMessage(errText string) (msg, hint string) {
	if m, h, ok := strings.Cut(errText, ". Try: "); ok {
		h = strings.TrimSpace(h)
		if h != "" && !strings.HasSuffix(h, ".") {
			h += "."
		}
		return m, h
	}
	return errText, "Write a canonical path pattern."
}

func isCIDRNotation(s string) bool {
	if strings.Count(s, "/") != 1 {
		return false
	}
	hostPart, _, _, err := splitRuleHostPort(s, true)
	if err != nil {
		return false
	}
	_, perr := ParseCIDR(hostPart)
	return perr == nil
}

func splitRuleHostPort(s string, isDeny bool) (host string, port int, hasPort bool, te *TargetError) {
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

func parseTCPPort(s string) (int, *TargetError) {
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("port %q must be between 1 and 65535", s),
			Hint:    "Pass a valid TCP port between 1 and 65535.",
		}
	}
	return p, nil
}

func parseIPOrCIDR(s string) (netip.Prefix, bool, *TargetError) {
	if strings.ContainsRune(s, '/') {
		pfx, err := ParseCIDR(s)
		if err != nil {
			return netip.Prefix{}, false, &TargetError{
				Code:    "bad_rule",
				Message: fmt.Sprintf("invalid CIDR prefix %q", s),
				Hint:    "Use CIDR notation such as 203.0.113.0/24.",
			}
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
	norm, te := normalizeASCIIHost(s, raw)
	if te != nil {
		return "", te
	}
	return norm, nil
}

func normalizeASCIIHost(s, display string) (string, *TargetError) {
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if norm == "" || len(norm) > 253 {
		return "", &TargetError{
			Code:    "bad_rule",
			Message: fmt.Sprintf("invalid host name %q", display),
			Hint:    "Pass a valid DNS host name such as api.example.com.",
		}
	}
	for label := range strings.SplitSeq(norm, ".") {
		if !validNetLabel(label) {
			return "", &TargetError{
				Code:    "bad_rule",
				Message: fmt.Sprintf("invalid host name %q", display),
				Hint:    "Pass a valid DNS host name such as api.example.com.",
			}
		}
	}
	return norm, nil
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
