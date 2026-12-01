// Package grant validates and formats network and door grant targets for the
// CLI, launcher policy sheet and egress policy engine (isolation spec 7.2,
// 9.3, 9.4).
package grant

import (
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
	parsed, te := parseNetTarget(raw, parseTargetOptions{
		isDeny:   opts.IsDeny,
		allowIDN: opts.AllowIDN,
	})
	if te != nil {
		code := te.Code
		if code == "bad_rule" {
			code = CodeInvalid
		}
		return "", &CheckError{
			Code: code,
			Msg:  te.Message,
			Hint: strings.TrimSuffix(te.Hint, "."),
		}
	}
	return parsed.Canonical, nil
}

// Private reports whether target is an IP literal or CIDR range overlapping
// any refused or private LAN range of isolation spec 7.2. The grant gate
// allows explicit private LAN grants on trusted hosts only, so CheckTarget
// and CheckHost do not refuse them directly (isolation spec 5.5).
func Private(target string) bool {
	parsed, te := parseNetTarget(target, parseTargetOptions{isDeny: true, allowIDN: true})
	if te != nil || parsed.Kind != NetRulePrefix {
		return false
	}
	return isPrivatePrefix(parsed.Prefix)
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
