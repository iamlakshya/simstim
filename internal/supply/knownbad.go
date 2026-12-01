package supply

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

// Advisory kinds defined by isolation spec 20.9.
const (
	KindVMM            = "vmm"
	KindKernel         = "kernel"
	KindGVisor         = "gvisor"
	KindTerminal       = "terminal"
	KindLaptopTerminal = "laptop_terminal"
)

// defaultAdvisories lists known-bad runtime and terminal versions cited in
// docs/research/build-facts.md and docs/research/isolation.md (spec 20.9).
var defaultAdvisories = []Advisory{
	{
		ID:        "GHSA-f47p-p25q-83rh",
		Kind:      KindVMM,
		Name:      "cloud-hypervisor",
		Before:    "51.2",
		Severity:  "high",
		CVSS:      8.9,
		Published: "2026-05-14",
		URL:       "https://github.com/cloud-hypervisor/cloud-hypervisor/security/advisories/GHSA-f47p-p25q-83rh",
	},
	{
		ID:        "GHSA-jmr4-g2hv-mjj6",
		Kind:      KindVMM,
		Name:      "cloud-hypervisor",
		Before:    "50.1",
		Severity:  "high",
		CVSS:      7.2,
		Published: "2026-02-20",
		URL:       "https://github.com/cloud-hypervisor/cloud-hypervisor/security/advisories/GHSA-jmr4-g2hv-mjj6",
	},
	{
		ID:        "CVE-2026-122192",
		Kind:      KindVMM,
		Name:      "firecracker",
		Before:    "1.17.0",
		Severity:  "high",
		CVSS:      7.5,
		Published: "2026-11-04",
		URL:       "https://github.com/firecracker-microvm/firecracker/security/advisories/GHSA-48ww-rqpp-2mgm",
	},
	{
		ID:        "CVE-2026-5747",
		Kind:      KindVMM,
		Name:      "firecracker",
		Before:    "1.15.1",
		Severity:  "high",
		CVSS:      8.7,
		Published: "2026-04-07",
		URL:       "https://github.com/firecracker-microvm/firecracker/security/advisories/GHSA-776c-mpj7-jm3r",
	},
	{
		ID:       "CVE-2024-56803",
		Kind:     KindLaptopTerminal,
		Name:     "ghostty",
		Before:   "1.0.1",
		Severity: "high",
		URL:      "https://nvd.nist.gov/vuln/detail/CVE-2024-56803",
	},
}

// DefaultAdvisories returns a copy of the built-in known-bad version list.
func DefaultAdvisories() []Advisory {
	return slices.Clone(defaultAdvisories)
}

// TerminalLibraryName returns the advisory name for the shadow terminal helper
// (`<name>-vt` in isolation spec 20.9).
func TerminalLibraryName() string {
	return brand.VTBinary
}

// ValidAdvisoryKind reports whether kind is one of the five advisory kinds of
// isolation spec 20.9.
func ValidAdvisoryKind(kind string) bool {
	switch kind {
	case KindVMM, KindKernel, KindGVisor, KindTerminal, KindLaptopTerminal:
		return true
	default:
		return false
	}
}

// ValidateAdvisory checks that adv satisfies the schema of isolation spec 20.9.
func ValidateAdvisory(adv Advisory) error {
	if strings.TrimSpace(adv.ID) == "" {
		return errors.New("supply: advisory entry is missing id. Try: set an advisory ID in release-manifest.json")
	}
	if !ValidAdvisoryKind(adv.Kind) {
		return fmt.Errorf("supply: advisory %s has unknown kind %q. Try: use vmm, kernel, gvisor, terminal or laptop_terminal", adv.ID, adv.Kind)
	}
	if strings.TrimSpace(adv.Name) == "" {
		return fmt.Errorf("supply: advisory %s is missing name. Try: set the runtime or terminal name", adv.ID)
	}
	if _, ok := ParseVersionParts(adv.Before); !ok {
		return fmt.Errorf("supply: advisory %s has invalid before version %q. Try: use a dotted version such as 51.2", adv.ID, adv.Before)
	}
	sev := strings.ToLower(strings.TrimSpace(adv.Severity))
	if sev == "" {
		return fmt.Errorf("supply: advisory %s is missing severity. Try: set severity (high when CVSS >= 7.0)", adv.ID)
	}
	if adv.CVSS >= 7.0 && sev != "high" && sev != "critical" {
		return fmt.Errorf("supply: advisory %s has CVSS %.1f with severity %q; want high. Try: set severity to high", adv.ID, adv.CVSS, adv.Severity)
	}
	if adv.Published != "" {
		if _, err := time.Parse("2006-01-02", adv.Published); err != nil {
			return fmt.Errorf("supply: advisory %s has invalid published date %q. Try: use YYYY-MM-DD", adv.ID, adv.Published)
		}
	}
	if adv.URL != "" {
		if err := checkHTTPSURL("advisory "+adv.ID, adv.URL); err != nil {
			return err
		}
	}
	return nil
}

// NormalizeItemName normalises a runtime or driver name to the canonical name
// used in release-manifest.json advisories (e.g. driver "chv" -> "cloud-hypervisor",
// driver "gvisor" -> "runsc").
func NormalizeItemName(kind, name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case KindVMM:
		switch n {
		case "chv", "cloud-hypervisor":
			return "cloud-hypervisor"
		case "ch-remote":
			return "cloud-hypervisor"
		case "firecracker", "nitro":
			return "firecracker"
		}
	case KindGVisor:
		if n == "gvisor" || n == "runsc" {
			return "runsc"
		}
	case KindKernel:
		if n == "" || n == "kata-kernel" || n == "guest" {
			return "guest"
		}
	}
	return n
}

// ParseVersionParts extracts dotted numeric version parts according to
// isolation spec 20.9: text before the first ASCII digit is dropped (such as
// "release-" in "release-20261102.0"), and text after the dotted number is
// dropped (such as "-1a2b3c4d" in "0.6.0-1a2b3c4d").
func ParseVersionParts(raw string) ([]int, bool) {
	s := strings.TrimSpace(raw)
	start := -1
	for i := range len(s) {
		if s[i] >= '0' && s[i] <= '9' {
			start = i
			break
		}
	}
	if start < 0 {
		return nil, false
	}
	s = s[start:]
	var parts []int
	i := 0
	for i < len(s) {
		j := i
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j == i {
			break
		}
		n, err := strconv.Atoi(s[i:j])
		if err != nil || n < 0 {
			return nil, false
		}
		parts = append(parts, n)
		if j < len(s) && s[j] == '.' && j+1 < len(s) && s[j+1] >= '0' && s[j+1] <= '9' {
			i = j + 1
			continue
		}
		break
	}
	if len(parts) == 0 {
		return nil, false
	}
	return parts, true
}

// CompareVersions compares two dotted version strings part by part under
// isolation spec 20.9 (missing trailing parts count as 0). Returns -1 if a < b,
// 0 if a == b, +1 if a > b, and ok=false if either version cannot be parsed.
func CompareVersions(a, b string) (int, bool) {
	pa, oka := ParseVersionParts(a)
	pb, okb := ParseVersionParts(b)
	if !oka || !okb {
		return 0, false
	}
	n := max(len(pa), len(pb))
	for i := range n {
		var va, vb int
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1, true
		}
		if va > vb {
			return 1, true
		}
	}
	return 0, true
}

// MatchAdvisory reports whether an item of (kind, name, version) matches adv
// under isolation spec 20.9: equal kind, equal normalised name, and version
// strictly below adv.Before.
func MatchAdvisory(kind, name, version string, adv Advisory) bool {
	k := strings.ToLower(strings.TrimSpace(kind))
	if k == "" || k != strings.ToLower(strings.TrimSpace(adv.Kind)) {
		return false
	}
	if NormalizeItemName(k, name) != NormalizeItemName(k, adv.Name) {
		return false
	}
	cmp, ok := CompareVersions(version, adv.Before)
	return ok && cmp < 0
}

// MatchingAdvisories returns every advisory in list that matches (kind, name, version).
func MatchingAdvisories(kind, name, version string, list []Advisory) []Advisory {
	var out []Advisory
	for _, adv := range list {
		if MatchAdvisory(kind, name, version, adv) {
			out = append(out, adv)
		}
	}
	return out
}

// ParseXTVersion parses a terminal's XTVERSION reply (with or without its
// surrounding DCS "\x1bP>|" and ST "\x1b\\" framing) per isolation spec 20.9:
// name is the leading ASCII letters in lower case, and version is the first
// dotted number in the reply.
func ParseXTVersion(reply string) (name, version string, ok bool) {
	s := reply
	if idx := strings.Index(s, "\x1bP>|"); idx >= 0 {
		s = s[idx+len("\x1bP>|"):]
		if end := strings.Index(s, "\x1b\\"); end >= 0 {
			s = s[:end]
		} else if end := strings.IndexByte(s, '\x07'); end >= 0 {
			s = s[:end]
		}
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", false
	}
	nEnd := 0
	for nEnd < len(s) && ((s[nEnd] >= 'a' && s[nEnd] <= 'z') || (s[nEnd] >= 'A' && s[nEnd] <= 'Z')) {
		nEnd++
	}
	if nEnd == 0 {
		return "", "", false
	}
	name = strings.ToLower(s[:nEnd])
	version = firstDottedNumber(s[nEnd:])
	if version == "" {
		return "", "", false
	}
	return name, version, true
}

func firstDottedNumber(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		j := i
		dots := 0
		for j < len(s) {
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			if j < len(s) && s[j] == '.' && j+1 < len(s) && s[j+1] >= '0' && s[j+1] <= '9' {
				dots++
				j++
				continue
			}
			break
		}
		if dots > 0 {
			return s[i:j]
		}
		i = j
	}
	return ""
}

// MatchXTVersion checks a laptop terminal's XTVERSION reply against all
// laptop_terminal entries in list (spec 7.7 and 20.9).
func MatchXTVersion(reply string, list []Advisory) (name, version string, matches []Advisory) {
	var ok bool
	name, version, ok = ParseXTVersion(reply)
	if !ok {
		return "", "", nil
	}
	return name, version, MatchingAdvisories(KindLaptopTerminal, name, version, list)
}

// CheckManifestAdvisories validates every advisory in m.Advisories and fails
// if any item in m.Items matches an advisory in m.Advisories (spec 20.9 #1).
func CheckManifestAdvisories(m ReleaseManifest) error {
	for _, adv := range m.Advisories {
		if err := ValidateAdvisory(adv); err != nil {
			return err
		}
	}
	return checkItemsAgainstAdvisories(m.Items, m.Advisories)
}

func checkItemsAgainstAdvisories(items []Item, advisories []Advisory) error {
	for _, it := range items {
		for _, adv := range advisories {
			if MatchAdvisory(it.Kind, it.Name, it.Version, adv) {
				return fmt.Errorf("release: %s %s matches %s. Try: bump the pin in guest/supply.lock", it.Name, it.Version, adv.ID)
			}
		}
	}
	return nil
}

// CheckLockAdvisories checks guest/supply.lock's kernel, VMM and gVisor pins
// against advisories and fails with the release error format when any matches.
func CheckLockAdvisories(l Lock, advisories []Advisory) error {
	for _, adv := range advisories {
		if err := ValidateAdvisory(adv); err != nil {
			return err
		}
	}
	for _, adv := range advisories {
		if MatchAdvisory(KindKernel, "guest", l.Kernel.Version, adv) {
			return fmt.Errorf("release: guest %s matches %s. Try: bump the pin in guest/supply.lock", l.Kernel.Version, adv.ID)
		}
		for _, v := range l.VMMs {
			if MatchAdvisory(KindVMM, v.Name, v.Version, adv) {
				return fmt.Errorf("release: %s %s matches %s. Try: bump the pin in guest/supply.lock", v.Name, v.Version, adv.ID)
			}
		}
		for _, p := range l.Pins {
			if strings.EqualFold(p.Name, KindGVisor) && MatchAdvisory(KindGVisor, "runsc", p.Ref, adv) {
				return fmt.Errorf("release: runsc %s matches %s. Try: bump the pin in guest/supply.lock", p.Ref, adv.ID)
			}
		}
	}
	return nil
}
