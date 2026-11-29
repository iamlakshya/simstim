// Package classify implements the five-step destination classifier and optional
// judge for network.unknown = "classify" (isolation spec 7.8).
package classify

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	// MaxPathBytes caps any HTTP path passed to the classifier or judge.
	MaxPathBytes = 256
	// MaxReasonBytes caps any reason string returned by a fixed check or judge.
	MaxReasonBytes = 200
)

// HostInfo is the Step 1 normalised representation of a destination host.
type HostInfo struct {
	Raw         string
	ASCII       string
	Unicode     string
	Registrable string
	IsIP        bool
	IsIDN       bool
}

// NormaliseHost performs Step 1 normalisation (spec 7.8): trims surrounding
// space, refuses NUL/control bytes and empty labels, converts non-ASCII host
// names to lower-case IDNA A-labels, strips one trailing dot, and rejects names
// longer than 253 bytes. Bare IP addresses return IsIP = true so Step 2 can
// refuse them explicitly.
func NormaliseHost(raw string) (HostInfo, error) {
	if strings.ContainsRune(raw, 0) {
		return HostInfo{}, errors.New("host contains a NUL byte")
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return HostInfo{}, errors.New("host is empty")
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f || s[i] == ' ' || s[i] == '\t' {
			return HostInfo{}, fmt.Errorf("host %q contains whitespace or control bytes", raw)
		}
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		clean := addr.WithZone("").Unmap().String()
		return HostInfo{Raw: raw, ASCII: clean, Unicode: clean, IsIP: true}, nil
	}
	if strings.HasPrefix(s, ".") || strings.Contains(s, "..") {
		return HostInfo{}, fmt.Errorf("host %q has an empty label", raw)
	}
	trimmed := strings.TrimSuffix(s, ".")
	if trimmed == "" || strings.HasSuffix(trimmed, ".") {
		return HostInfo{}, fmt.Errorf("host %q has an empty label", raw)
	}

	nonASCII := hasNonASCII(trimmed)
	ascii := strings.ToLower(trimmed)
	if nonASCII {
		a, err := idna.Lookup.ToASCII(trimmed)
		if err != nil {
			return HostInfo{}, fmt.Errorf("host %q is not a valid IDN: %w", raw, err)
		}
		ascii = strings.ToLower(strings.TrimSuffix(a, "."))
	}
	if ascii == "" || len(ascii) > 253 {
		return HostInfo{}, fmt.Errorf("host %q exceeds 253 bytes", raw)
	}
	if err := validateASCIILabels(ascii); err != nil {
		return HostInfo{}, fmt.Errorf("host %q: %w", raw, err)
	}

	unicodeHost := ascii
	if u, err := idna.Lookup.ToUnicode(ascii); err == nil && u != "" {
		unicodeHost = u
	}
	isIDN := nonASCII || hasNonASCII(unicodeHost) || hasPunycodeLabel(ascii)

	reg := ""
	if eTLD1, err := publicsuffix.EffectiveTLDPlusOne(ascii); err == nil && eTLD1 != "" {
		reg = eTLD1
	}
	return HostInfo{
		Raw:         raw,
		ASCII:       ascii,
		Unicode:     unicodeHost,
		Registrable: reg,
		IsIDN:       isIDN,
	}, nil
}

func validateASCIILabels(host string) error {
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("invalid label length in %q", label)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("label %q starts or ends with a hyphen", label)
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return fmt.Errorf("invalid character %q in label %q", c, label)
			}
		}
	}
	return nil
}

// SanitisePath strips any query string or fragment, removes control characters,
// and truncates cleanly to at most MaxPathBytes (256) valid UTF-8 bytes.
func SanitisePath(raw string) string {
	p := raw
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = stripControls(p, false)
	return truncateUTF8(p, MaxPathBytes)
}

// SanitiseReason collapses control characters and whitespace into a single line
// of at most MaxReasonBytes (200) valid UTF-8 bytes.
func SanitiseReason(raw string) string {
	s := stripControls(raw, true)
	s = strings.Join(strings.Fields(s), " ")
	return truncateUTF8(s, MaxReasonBytes)
}

func stripControls(s string, replaceWithSpace bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			if replaceWithSpace {
				b.WriteByte(' ')
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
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
	for label := range strings.SplitSeq(s, ".") {
		if strings.HasPrefix(label, "xn--") {
			return true
		}
	}
	return false
}
