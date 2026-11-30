package classify

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"
)

type compiledLookalikeTarget struct {
	host      string
	reg       string
	hostSkel  string
	regSkel   string
	sld       string
	sldSkel   string
	tld       string
	isBuiltin bool
}

var (
	builtinProtectedTargetsOnce sync.Once
	builtinProtectedTargetsVal  []compiledLookalikeTarget
)

// builtinProtectedTargets returns the precompiled high-value code, registry,
// model and security hosts whose confusable lookalikes and single-edit typos
// are always refused (spec 7.8 and docs/research/isolation.md).
func builtinProtectedTargets() []compiledLookalikeTarget {
	builtinProtectedTargetsOnce.Do(func() {
		hosts := []string{
			"github.com",
			"api.github.com",
			"githubusercontent.com",
			"gitlab.com",
			"bitbucket.org",
			"npmjs.org",
			"registry.npmjs.org",
			"pypi.org",
			"pythonhosted.org",
			"golang.org",
			"proxy.golang.org",
			"crates.io",
			"rubygems.org",
			"anthropic.com",
			"api.anthropic.com",
			"openai.com",
			"api.openai.com",
			"googleapis.com",
			"amazonaws.com",
			"cloudflare.com",
			"docker.com",
			"docker.io",
			"aquasecurity.org",
			"aquasec.com",
		}
		compiled := make([]compiledLookalikeTarget, len(hosts))
		for i, h := range hosts {
			compiled[i] = compileLookalikeTarget(h, true)
		}
		builtinProtectedTargetsVal = compiled
	})
	return builtinProtectedTargetsVal
}

func compileLookalikeTarget(target string, isBuiltin bool) compiledLookalikeTarget {
	tReg := target
	if r, err := publicsuffix.EffectiveTLDPlusOne(target); err == nil && r != "" {
		tReg = r
	}
	tSLD, tTLD := splitSLDTLD(tReg)
	return compiledLookalikeTarget{
		host:      target,
		reg:       tReg,
		hostSkel:  confusableSkeleton(target),
		regSkel:   confusableSkeleton(tReg),
		sld:       tSLD,
		sldSkel:   confusableSkeleton(tSLD),
		tld:       tTLD,
		isBuiltin: isBuiltin,
	}
}

func checkLookalike(info HostInfo, allowedHosts []string) (string, bool) {
	if info.ASCII == "" || info.IsIP {
		return "", false
	}

	candFullSkel := confusableSkeleton(info.Unicode)
	candReg := info.Registrable
	candRegUnicode := candReg
	if info.IsIDN && candReg != "" {
		candRegUnicode = registrableUnicode(info.Unicode, candReg)
	}
	candRegSkel := confusableSkeleton(candRegUnicode)
	candSLD, candTLD := splitSLDTLD(candReg)
	candSLDSkel := confusableSkeleton(candSLD)

	for _, target := range builtinProtectedTargets() {
		if reason, hit := matchLookalikeTarget(info.ASCII, candFullSkel, candReg, candRegSkel, candSLD, candSLDSkel, candTLD, target); hit {
			return reason, true
		}
	}
	for _, h := range allowedHosts {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(h), "*."), "."))
		if h == "" || strings.ContainsAny(h, ":/") {
			continue
		}
		target := compileLookalikeTarget(h, false)
		if reason, hit := matchLookalikeTarget(info.ASCII, candFullSkel, candReg, candRegSkel, candSLD, candSLDSkel, candTLD, target); hit {
			return reason, true
		}
	}
	return "", false
}

func matchLookalikeTarget(
	candASCII, candFullSkel, candReg, candRegSkel, candSLD, candSLDSkel, candTLD string,
	target compiledLookalikeTarget,
) (string, bool) {
	if candASCII == target.host || candASCII == target.reg || strings.HasSuffix(candASCII, "."+target.reg) {
		return "", false
	}
	if candFullSkel == target.hostSkel || (candReg != "" && candRegSkel == target.regSkel) {
		return "confusable lookalike of " + target.reg, true
	}
	if candTLD != target.tld || candSLD == target.sld || candSLD == "" {
		return "", false
	}
	if len(target.sld) >= 6 && len(candSLD) >= 5 {
		if damerauLevenshteinAtMost1(candSLD, target.sld) {
			return fmt.Sprintf("lookalike domain %q resembles %s", candReg, target.reg), true
		}
		if candSLDSkel == target.sldSkel {
			return fmt.Sprintf("confusable lookalike %q resembles %s", candReg, target.reg), true
		}
		return "", false
	}
	if target.isBuiltin && (len(target.sld) == 4 || len(target.sld) == 5) && shortBuiltinLookalike(candSLD, target.sld) {
		return fmt.Sprintf("lookalike domain %q resembles %s", candReg, target.reg), true
	}
	return "", false
}

// shortBuiltinLookalike checks 4- and 5-letter built-in protected second-level
// labels (such as pypi and npmjs) for visually close letter/digraph
// substitutions (i/j/l/1, o/0, rn/m, vv/w, cl/d) or an adjacent swap. Ordinary
// insertions and deletions remain restricted to labels of 6+ letters.
func shortBuiltinLookalike(a, b string) bool {
	return isAdjacentSwap(a, b) || isVisualCharSub(a, b) || isVisualDigraphSub(a, b)
}

func isAdjacentSwap(a, b string) bool {
	if len(a) != len(b) || len(a) < 2 {
		return false
	}
	mismatches := 0
	var pos [2]int
	for i := range len(a) {
		if a[i] != b[i] {
			if mismatches < 2 {
				pos[mismatches] = i
			}
			mismatches++
			if mismatches > 2 {
				return false
			}
		}
	}
	return mismatches == 2 && pos[1] == pos[0]+1 && a[pos[0]] == b[pos[1]] && a[pos[1]] == b[pos[0]]
}

func isVisualCharSub(a, b string) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	diffIdx := -1
	for i := range len(a) {
		if a[i] != b[i] {
			if diffIdx >= 0 {
				return false
			}
			diffIdx = i
		}
	}
	return diffIdx >= 0 && visuallyCloseByte(a[diffIdx], b[diffIdx])
}

func visuallyCloseByte(a, b byte) bool {
	return visualByteClass(a) != 0 && visualByteClass(a) == visualByteClass(b)
}

func visualByteClass(c byte) byte {
	switch c {
	case 'i', 'j', 'l', '1':
		return 1
	case 'o', '0':
		return 2
	default:
		return 0
	}
}

func isVisualDigraphSub(a, b string) bool {
	short, long := a, b
	if len(a) > len(b) {
		short, long = b, a
	}
	if len(long)-len(short) != 1 || len(short) == 0 {
		return false
	}
	i := 0
	for i < len(short) && short[i] == long[i] {
		i++
	}
	if i == len(short) || short[i+1:] != long[i+2:] {
		return false
	}
	pair := long[i : i+2]
	switch short[i] {
	case 'm':
		return pair == "rn"
	case 'w':
		return pair == "vv"
	case 'd':
		return pair == "cl"
	default:
		return false
	}
}

func registrableUnicode(unicodeHost, asciiReg string) string {
	regLabels := strings.Count(asciiReg, ".") + 1
	parts := strings.Split(unicodeHost, ".")
	if len(parts) <= regLabels {
		return unicodeHost
	}
	return strings.Join(parts[len(parts)-regLabels:], ".")
}

func splitSLDTLD(reg string) (sld, tld string) {
	if reg == "" {
		return "", ""
	}
	before, after, ok := strings.Cut(reg, ".")
	if !ok {
		return reg, ""
	}
	return before, after
}

// confusableSkeleton maps a Unicode host or label into an ASCII confusable
// skeleton following UTS #39 principles: NFKD decomposition, combining-mark
// removal, Cyrillic/Greek/Latin-homoglyph folding, and common ASCII lookalike
// folding (0->o, 1->l, rn->m, vv->w).
func confusableSkeleton(s string) string {
	decomposed := norm.NFKD.String(strings.ToLower(s))
	var b strings.Builder
	b.Grow(len(decomposed))
	for _, r := range decomposed {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if mapped, ok := homoglyphMap[r]; ok {
			b.WriteString(mapped)
			continue
		}
		switch r {
		case '0':
			b.WriteByte('o')
		case '1':
			b.WriteByte('l')
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	out = strings.ReplaceAll(out, "rn", "m")
	out = strings.ReplaceAll(out, "vv", "w")
	return out
}

// homoglyphMap covers common Cyrillic, Greek and Latin-extended confusables
// observed in IDN spoofing attacks (UTS #39).
var homoglyphMap = map[rune]string{
	// Cyrillic
	'а': "a", 'в': "b", 'с': "c", 'е': "e", 'ё': "e", 'һ': "h", 'н': "h",
	'і': "i", 'ї': "i", 'ј': "j", 'к': "k", 'ӏ': "l", 'м': "m", 'о': "o",
	'р': "p", 'ѕ': "s", 'т': "t", 'у': "y", 'х': "x", 'ԁ': "d", 'ɡ': "g",
	'ԛ': "q", 'ԝ': "w", 'ѵ': "v",
	// Greek
	'α': "a", 'β': "b", 'ε': "e", 'η': "n", 'ι': "i", 'κ': "k", 'μ': "u",
	'ν': "v", 'ο': "o", 'ρ': "p", 'ς': "c", 'τ': "t", 'υ': "u", 'χ': "x",
	// Latin lookalikes
	'ı': "i", 'ł': "l", 'ø': "o", 'ß': "ss", 'æ': "ae", 'œ': "oe",
}

// damerauLevenshteinAtMost1 reports whether a and b differ by at most 1 single
// edit (substitution, insertion, deletion or adjacent transposition).
func damerauLevenshteinAtMost1(a, b string) bool {
	la, lb := len(a), len(b)
	diff := la - lb
	if diff < -1 || diff > 1 {
		return false
	}
	if la == lb {
		mismatches := 0
		var pos [2]int
		for i := range la {
			if a[i] != b[i] {
				if mismatches < 2 {
					pos[mismatches] = i
				}
				mismatches++
				if mismatches > 2 {
					return false
				}
			}
		}
		if mismatches <= 1 {
			return true
		}
		return pos[1] == pos[0]+1 && a[pos[0]] == b[pos[1]] && a[pos[1]] == b[pos[0]]
	}
	short, long := a, b
	if la > lb {
		short, long = b, a
	}
	i, j, edits := 0, 0, 0
	for i < len(short) && j < len(long) {
		if short[i] == long[j] {
			i++
			j++
			continue
		}
		edits++
		if edits > 1 {
			return false
		}
		j++
	}
	return true
}

// checkDNSTunnel detects long random-looking subdomain labels typical of DNS
// tunnelling and subdomain exfiltration (spec 7.8).
func checkDNSTunnel(info HostInfo) (string, bool) {
	if info.ASCII == "" || info.IsIP {
		return "", false
	}
	sub := info.ASCII
	if info.Registrable != "" {
		if info.ASCII == info.Registrable {
			return "", false
		}
		sub = strings.TrimSuffix(info.ASCII, "."+info.Registrable)
	}
	labels := strings.Split(sub, ".")
	highEntropyChars := 0
	highEntropyLabels := 0
	for _, label := range labels {
		if label == "" || strings.HasPrefix(label, "xn--") {
			continue
		}
		n := len(label)
		ent := shannonEntropy(label)
		if n >= 32 && isPureHex(label) && ent >= 2.7 {
			return fmt.Sprintf("hex-encoded DNS tunnel label (%d chars)", n), true
		}
		if n >= 40 && !strings.Contains(label, "-") && ent >= 3.5 {
			return fmt.Sprintf("long high-entropy label (%d chars)", n), true
		}
		if n >= 50 && ent >= 3.8 {
			return fmt.Sprintf("long high-entropy label (%d chars)", n), true
		}
		if n >= 20 && !strings.Contains(label, "-") && ent >= 3.5 && hasDigitAndLetter(label) {
			highEntropyChars += n
			highEntropyLabels++
		}
	}
	if highEntropyLabels >= 2 && highEntropyChars >= 44 {
		return fmt.Sprintf("multi-label encoded DNS tunnel (%d chars across %d labels)", highEntropyChars, highEntropyLabels), true
	}
	return "", false
}

func hasDigitAndLetter(s string) bool {
	var digit, letter bool
	for i := range len(s) {
		c := s[i]
		if c >= '0' && c <= '9' {
			digit = true
		} else if c >= 'a' && c <= 'z' {
			letter = true
		}
	}
	return digit && letter
}

func isPureHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return len(s) > 0
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := range len(s) {
		counts[s[i]]++
	}
	n := float64(len(s))
	ent := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}
