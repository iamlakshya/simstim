// Package grant validates and formats network and door grant targets for the
// CLI, launcher policy sheet and egress policy engine (isolation spec 7.2,
// 9.3, 9.4).
package grant

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// Error codes returned by CheckTarget (isolation spec 9.3).
const (
	CodeWildcard = "grant_wildcard"
	CodeIDN      = "grant_idn"
	CodeInvalid  = "bad_target"
)

// CheckError is a policy target check failure with a machine-readable code and
// a user-facing Try: hint.
type CheckError struct {
	Code string
	Msg  string
	Hint string
}

func (e *CheckError) Error() string {
	if e.Hint != "" {
		return e.Msg + ". Try: " + e.Hint
	}
	return e.Msg
}

// CheckOptions configures how CheckTarget validates a network target.
type CheckOptions struct {
	// AllowIDN permits non-ASCII internationalised domain names and returns
	// their canonical ASCII Punycode (xn--) form.
	AllowIDN bool
	// IsDeny relaxes allow-only restrictions such as shared-suffix wildcards
	// and non-ASCII IDN confirmation.
	IsDeny bool
}

// DisplayHost holds the normalised ASCII and Unicode forms of a host plus its
// Public Suffix List registrable domain split for highlighting in the launcher
// policy sheet and CLI output (isolation spec 9.4).
type DisplayHost struct {
	Raw         string
	ASCII       string
	Unicode     string
	Prefix      string
	Registrable string
	IsIDN       bool
	IsIP        bool
}

// FormatHost normalises host and splits it into subdomain prefix and
// registrable domain (effective TLD+1) while exposing both Unicode and ASCII
// Punycode (xn--) forms for internationalised names.
func FormatHost(raw string) DisplayHost {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		clean := addr.WithZone("").Unmap().String()
		return DisplayHost{Raw: raw, ASCII: clean, Unicode: clean, IsIP: true}
	}
	trimmed := strings.TrimSuffix(s, ".")
	ascii := strings.ToLower(trimmed)
	if hasNonASCII(trimmed) {
		if a, err := idna.Lookup.ToASCII(trimmed); err == nil && a != "" {
			ascii = strings.ToLower(a)
		}
	}
	unicodeHost := ascii
	if u, err := idna.Lookup.ToUnicode(ascii); err == nil && u != "" {
		unicodeHost = u
	}
	isIDN := hasNonASCII(trimmed) || hasNonASCII(unicodeHost) || hasPunycodeLabel(ascii)
	reg := ""
	prefix := ""
	if eTLD1, err := publicsuffix.EffectiveTLDPlusOne(ascii); err == nil && eTLD1 != "" {
		reg = eTLD1
		if ascii != eTLD1 && strings.HasSuffix(ascii, "."+eTLD1) {
			prefix = strings.TrimSuffix(ascii, eTLD1)
		}
	}
	return DisplayHost{
		Raw:         raw,
		ASCII:       ascii,
		Unicode:     unicodeHost,
		Prefix:      prefix,
		Registrable: reg,
		IsIDN:       isIDN,
	}
}

// FormatDisplayParts returns the prefix, bold registrable domain (or full host
// when no registrable split applies), optional ":port" suffix, and optional
// ASCII Punycode note for internationalised names.
func FormatDisplayParts(host string, port int) (prefix, bold, portSuffix, asciiNote string) {
	dh := FormatHost(host)
	if port > 0 {
		portSuffix = ":" + strconv.Itoa(port)
	}
	if dh.IsIP {
		if strings.Contains(dh.ASCII, ":") && port > 0 {
			return "", "[" + dh.ASCII + "]", portSuffix, ""
		}
		return "", dh.ASCII, portSuffix, ""
	}
	if dh.IsIDN && dh.Unicode != "" && dh.Unicode != dh.ASCII {
		asciiNote = dh.ASCII
		// Split Unicode registrable domain if possible so the user sees the
		// registrable part highlighted while the ASCII xn-- form sits beside it.
		if uReg, err := idna.Lookup.ToUnicode(dh.Registrable); err == nil && uReg != "" {
			if dh.Unicode == uReg {
				return "", uReg, portSuffix, asciiNote
			}
			if strings.HasSuffix(dh.Unicode, "."+uReg) {
				return strings.TrimSuffix(dh.Unicode, uReg), uReg, portSuffix, asciiNote
			}
		}
		return "", dh.Unicode, portSuffix, asciiNote
	}
	if dh.Registrable != "" {
		return dh.Prefix, dh.Registrable, portSuffix, ""
	}
	return "", dh.ASCII, portSuffix, ""
}

// CheckTarget validates a user-supplied network rule target (host, host:port,
// *.domain[:port], IP[:port], CIDR[:port], or "METHOD host[:port]/path") and
// returns its canonical ASCII rule string.
//
// In allow mode it refuses:
//   - wildcards over public or shared suffixes (grant_wildcard, spec 7.2 & 9.3),
//   - non-ASCII internationalised host names unless opts.AllowIDN is set
//     (grant_idn, spec 9.3).
func CheckTarget(raw string, opts CheckOptions) (string, *CheckError) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", &CheckError{
			Code: CodeInvalid,
			Msg:  "target is empty",
			Hint: "Pass a host such as api.example.com or api.example.com:8443",
		}
	}
	method, targetPart, pathPart, ce := splitTargetMethodPath(s)
	if ce != nil {
		return "", ce
	}
	hostPart, portStr, hasPort, ce := splitHostPort(targetPart)
	if ce != nil {
		return "", ce
	}
	if strings.Contains(hostPart, "/") {
		pfx, perr := ParseCIDR(hostPart)
		if perr != nil {
			return "", &CheckError{
				Code: CodeInvalid,
				Msg:  fmt.Sprintf("%q is not a valid CIDR range", raw),
				Hint: "Pass a CIDR prefix such as 203.0.113.0/24",
			}
		}
		return formatCheckedTarget(method, pfx.Masked().String(), portStr, hasPort, pathPart), nil
	}
	if addr, aerr := netip.ParseAddr(hostPart); aerr == nil {
		clean := addr.WithZone("").Unmap().String()
		if hasPort && strings.Contains(clean, ":") {
			clean = "[" + clean + "]"
		}
		return formatCheckedTarget(method, clean, portStr, hasPort, pathPart), nil
	}
	asciiHost, ce := checkTargetHostName(raw, hostPart, opts)
	if ce != nil {
		return "", ce
	}
	return formatCheckedTarget(method, asciiHost, portStr, hasPort, pathPart), nil
}

func splitTargetMethodPath(s string) (method, targetPart, pathPart string, ce *CheckError) {
	m, rest, err := splitMethod(s)
	if err != nil {
		return "", "", "", targetErrToCheckErr(err)
	}
	if strings.Contains(rest, "://") {
		return "", "", "", &CheckError{
			Code: CodeInvalid,
			Msg:  fmt.Sprintf("%q must be a host name, not a URL with a scheme", s),
			Hint: "Drop the scheme and pass a host such as api.example.com or GET api.example.com/v1/*",
		}
	}
	tp, pp, err := splitPath(rest)
	if err != nil {
		return "", "", "", targetErrToCheckErr(err)
	}
	return m, tp, pp, nil
}

func targetErrToCheckErr(err error) *CheckError {
	if te, ok := IsTargetError(err); ok {
		return &CheckError{Code: CodeInvalid, Msg: te.Message, Hint: strings.TrimSuffix(te.Hint, ".")}
	}
	return &CheckError{Code: CodeInvalid, Msg: err.Error(), Hint: "Pass a host such as api.example.com"}
}

func formatCheckedTarget(method, host, portStr string, hasPort bool, pathPart string) string {
	var b strings.Builder
	if method != "" {
		b.WriteString(method)
		b.WriteByte(' ')
	}
	b.WriteString(host)
	if hasPort {
		b.WriteByte(':')
		b.WriteString(portStr)
	}
	b.WriteString(pathPart)
	return b.String()
}

func checkTargetHostName(raw, hostPart string, opts CheckOptions) (string, *CheckError) {
	wildcard := false
	checkHost := hostPart
	if strings.HasPrefix(checkHost, "*.") {
		wildcard = true
		checkHost = checkHost[2:]
	}
	trimmed := strings.TrimSuffix(checkHost, ".")
	if trimmed == "" {
		return "", &CheckError{
			Code: CodeInvalid,
			Msg:  fmt.Sprintf("%q is not a valid host name", raw),
			Hint: "Pass a host such as api.example.com",
		}
	}
	nonASCII := hasNonASCII(trimmed)
	asciiHost, aerr := toASCIIHost(trimmed)
	if aerr != nil {
		return "", &CheckError{
			Code: CodeInvalid,
			Msg:  fmt.Sprintf("%q is not a valid host name", raw),
			Hint: "Pass a host such as api.example.com",
		}
	}
	if !opts.IsDeny && nonASCII && !opts.AllowIDN {
		shownASCII := asciiHost
		if wildcard {
			shownASCII = "*." + shownASCII
		}
		return "", &CheckError{
			Code: CodeIDN,
			Msg:  fmt.Sprintf("%s holds characters that are not Latin. Its ASCII form is %s", hostPart, shownASCII),
			Hint: "Type the name as you mean it, with --idn",
		}
	}
	if wildcard {
		if _, ipErr := netip.ParseAddr(asciiHost); ipErr == nil {
			return "", &CheckError{
				Code: CodeInvalid,
				Msg:  fmt.Sprintf("wildcard %q cannot match an IP address", raw),
				Hint: "Use a CIDR prefix instead",
			}
		}
		if !opts.IsDeny && IsSharedSuffix(asciiHost) {
			return "", &CheckError{
				Code: CodeWildcard,
				Msg:  hostPart + " covers sites of many owners",
				Hint: "Grant the one host you need, such as myapp." + asciiHost,
			}
		}
		asciiHost = "*." + asciiHost
	}
	return asciiHost, nil
}

// Private reports whether target is an IP literal or CIDR range overlapping
// any refused or private LAN range of isolation spec 7.2. The grant gate
// allows explicit private LAN grants on trusted hosts only, so CheckTarget
// and CheckHost do not refuse them directly (isolation spec 5.5).
func Private(target string) bool {
	s := strings.TrimSpace(target)
	if s == "" {
		return false
	}
	if _, rest, err := splitMethod(s); err == nil {
		s = rest
	}
	if targetPart, _, err := splitPath(s); err == nil {
		s = targetPart
	}
	hostPart, _, _, ce := splitHostPort(s)
	if ce != nil {
		return false
	}
	pfx, ok, err := parseIPOrCIDR(hostPart)
	if err != nil || !ok {
		return false
	}
	return isPrivatePrefix(pfx)
}

// IsSharedSuffix reports whether domain is itself a public or private shared
// suffix on the Public Suffix List (such as "com", "co.uk", "vercel.app",
// "github.io") or the base of a wildcard PSL suffix rule (such as "run.app",
// "compute.amazonaws.com", "r.appspot.com" or "ck").
func IsSharedSuffix(domain string) bool {
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if clean == "" {
		return true
	}
	if suffix, _ := publicsuffix.PublicSuffix(clean); suffix == clean {
		return true
	}
	probe := "psl-probe-0." + clean
	if subSuffix, _ := publicsuffix.PublicSuffix(probe); subSuffix == probe {
		return true
	}
	return false
}

func splitHostPort(s string) (host, portStr string, hasPort bool, ce *CheckError) {
	if strings.HasPrefix(s, "[") {
		if h, p, err := net.SplitHostPort(s); err == nil {
			if err := checkPort(p, s); err != nil {
				return "", "", false, err
			}
			return h, p, true, nil
		}
		if strings.HasSuffix(s, "]") {
			return s[1 : len(s)-1], "", false, nil
		}
		return "", "", false, &CheckError{
			Code: CodeInvalid,
			Msg:  fmt.Sprintf("invalid IPv6 target %q", s),
			Hint: "Wrap IPv6 addresses in brackets, such as [2001:db8::1]:443",
		}
	}
	if strings.Count(s, ":") > 1 {
		return s, "", false, nil
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		p := s[i+1:]
		if err := checkPort(p, s); err != nil {
			return "", "", false, err
		}
		return s[:i], p, true, nil
	}
	return s, "", false, nil
}

func checkPort(p, full string) *CheckError {
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return &CheckError{
			Code: CodeInvalid,
			Msg:  fmt.Sprintf("port %q in %q must be between 1 and 65535", p, full),
			Hint: "Pass a TCP port between 1 and 65535",
		}
	}
	return nil
}

func toASCIIHost(s string) (string, error) {
	if hasNonASCII(s) {
		a, err := idna.Lookup.ToASCII(s)
		if err != nil {
			return "", fmt.Errorf("idna to ASCII: %w", err)
		}
		s = a
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" || len(s) > 253 {
		return "", fmt.Errorf("invalid host length %d", len(s))
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid label %q", label)
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return "", fmt.Errorf("invalid character in label %q", label)
			}
		}
	}
	return s, nil
}

func hasNonASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

func hasPunycodeLabel(s string) bool {
	for label := range strings.SplitSeq(strings.ToLower(s), ".") {
		if strings.HasPrefix(label, "xn--") {
			return true
		}
	}
	return false
}
