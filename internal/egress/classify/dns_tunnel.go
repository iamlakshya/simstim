package classify

import (
	"fmt"
	"math"
	"strings"
)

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
