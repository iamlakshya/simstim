// Package redact provides the shared secret-value and credential-token-shape
// redaction used by session logs, debug bundles and host log capture
// (decision 0064: one source of truth).
package redact

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/egress/rules"
)

const (
	// MinSecretLen is the shortest literal secret value replaced in logs and
	// debug files so tiny values like "1" do not corrupt unrelated output.
	MinSecretLen = 4
	// minMultilineLineLen is the shortest trimmed line of a multiline secret
	// (such as a PEM key body) added as an individual redaction needle.
	minMultilineLineLen = 12
	// Placeholder replaces literal session and config secret values.
	Placeholder = "<secret>"
)

// Rule is one literal needle and its replacement text.
type Rule struct {
	Needle []byte
	With   []byte
}

// Pattern is one compiled token-shape rule loaded from secrets-patterns.toml.
type Pattern struct {
	ID          string
	Description string
	Source      string
	Re          *regexp.Regexp
	hints       [][]byte
}

type patternFile struct {
	Patterns []patternEntry `toml:"patterns"`
}

type patternEntry struct {
	ID          string `toml:"id"`
	Description string `toml:"description"`
	Regex       string `toml:"regex"`
	Source      string `toml:"source"`
}

var (
	secretPatternsTOML = rules.SecretPatternsTOML
	patternsOnce       sync.Once
	patterns           []Pattern
	errPatterns        error
	ansiEscapeRe       = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))`)
)

// StripANSI removes terminal CSI and OSC escape sequences from b so escape
// terminators such as "m" in SGR colour codes cannot hide an adjacent token
// from word-boundary redaction.
func StripANSI(b []byte) []byte {
	if bytes.IndexByte(b, '\x1b') < 0 {
		return b
	}
	return ansiEscapeRe.ReplaceAll(b, nil)
}

func loadPatternsOnce() ([]Pattern, error) {
	patternsOnce.Do(func() {
		patterns, errPatterns = compilePatterns(secretPatternsTOML())
	})
	return patterns, errPatterns
}

func compilePatterns(raw []byte) ([]Pattern, error) {
	var pf patternFile
	if err := toml.Unmarshal(raw, &pf); err != nil {
		return nil, fmt.Errorf("redact: decode embedded rules/secrets-patterns.toml: %w", err)
	}
	out := make([]Pattern, 0, len(pf.Patterns))
	for _, p := range pf.Patterns {
		if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.Regex) == "" {
			return nil, errors.New("redact: rules/secrets-patterns.toml entry missing id or regex")
		}
		if strings.TrimSpace(p.Source) == "" {
			return nil, fmt.Errorf("redact: rules/secrets-patterns.toml entry %q missing source link", p.ID)
		}
		re, err := regexp.Compile(p.Regex)
		if err != nil {
			return nil, fmt.Errorf("redact: compile pattern %q: %w", p.ID, err)
		}
		out = append(out, Pattern{
			ID:          p.ID,
			Description: p.Description,
			Source:      p.Source,
			Re:          re,
			hints:       patternLiteralHints(p.Regex),
		})
	}
	return out, nil
}

// Patterns returns a fresh copy of the compiled built-in credential
// token-shape rules loaded from internal/egress/rules/secrets-patterns.toml.
func Patterns() ([]Pattern, error) {
	pats, err := loadPatternsOnce()
	if err != nil {
		return nil, err
	}
	return slices.Clone(pats), nil
}

// PlaceholderForPattern returns the bundle-style placeholder for a token-shape
// pattern ID from secrets-patterns.toml, such as <secret:github-pat>.
func PlaceholderForPattern(id string) string {
	return "<secret:" + id + ">"
}

// TokenShapesChecked replaces every match of the embedded secrets-patterns.toml
// rules in b with <secret:<id>> and returns the redacted bytes, match count,
// and any error loading the embedded rules.
func TokenShapesChecked(b []byte) ([]byte, int, error) {
	pats, err := loadPatternsOnce()
	if err != nil {
		return nil, 0, err
	}
	if len(b) == 0 {
		return b, 0, nil
	}
	total := 0
	for _, p := range pats {
		if !mayMatchHints(b, p.hints) || !p.Re.Match(b) {
			continue
		}
		ph := []byte(PlaceholderForPattern(p.ID))
		b = p.Re.ReplaceAllFunc(b, func(_ []byte) []byte {
			total++
			return ph
		})
	}
	return b, total, nil
}

// TokenShapes replaces every match of the embedded secrets-patterns.toml rules
// in b with <secret:<id>> and returns the redacted bytes and match count.
// Both `logs` and debug bundles call this function. It panics rather than
// failing open if the embedded pattern rules cannot be loaded.
func TokenShapes(b []byte) ([]byte, int) {
	out, n, err := TokenShapesChecked(b)
	if err != nil {
		panic(err)
	}
	return out, n
}

// RedactTokenShapes strips terminal ANSI escape sequences from b and replaces
// every match of the embedded secrets-patterns.toml rules with <secret:<id>>,
// returning the redacted bytes.
//
// Keep "Redact" in the name and keep a single return value: CodeQL's
// go/clear-text-logging query recognises single-return callees whose name
// contains "redact" as ObfuscatorCall barriers (and does not read
// models-as-data barrierModel entries for clear-text logging).
func RedactTokenShapes(b []byte) []byte {
	out, _ := TokenShapes(StripANSI(b))
	return out
}

// HasTokenShapeChecked reports whether b matches any credential token shape in
// secrets-patterns.toml, returning any error loading the embedded rules.
func HasTokenShapeChecked(b []byte) (bool, error) {
	pats, err := loadPatternsOnce()
	if err != nil {
		return false, err
	}
	if len(b) == 0 {
		return false, nil
	}
	for _, p := range pats {
		if mayMatchHints(b, p.hints) && p.Re.Match(b) {
			return true, nil
		}
	}
	return false, nil
}

// HasTokenShape reports whether b matches any credential token shape in
// secrets-patterns.toml. It panics rather than failing open if the embedded
// pattern rules cannot be loaded.
func HasTokenShape(b []byte) bool {
	ok, err := HasTokenShapeChecked(b)
	if err != nil {
		panic(err)
	}
	return ok
}

// BuildRules turns literal secret values into deduplicated, longest-first
// replacement rules covering raw, URL-escaped, JSON-escaped and slog-quoted
// forms.
func BuildRules(values []string, with string) []Rule {
	if len(values) == 0 {
		return nil
	}
	pairs := make([][2]string, 0, len(values))
	for _, v := range values {
		pairs = append(pairs, [2]string{v, with})
	}
	return BuildRulesFromPairs(pairs)
}

// BuildRulesFromPairs turns (value, replacement) pairs into deduplicated,
// longest-first replacement rules covering raw, URL-escaped, JSON-escaped and
// slog-quoted forms.
func BuildRulesFromPairs(pairs [][2]string) []Rule {
	if len(pairs) == 0 {
		return nil
	}
	var out []Rule
	seen := make(map[string]bool, len(pairs)*4)
	for _, pair := range pairs {
		v, with := pair[0], pair[1]
		if len(v) < MinSecretLen {
			continue
		}
		for _, f := range EscapedForms(v) {
			if len(f) < MinSecretLen || seen[f] {
				continue
			}
			seen[f] = true
			out = append(out, Rule{Needle: []byte(f), With: []byte(with)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].Needle) > len(out[j].Needle) })
	return out
}

// MergeRules combines multiple rule slices, deduplicating by needle and sorting
// longest-first.
func MergeRules(lists ...[]Rule) []Rule {
	total := 0
	for _, l := range lists {
		total += len(l)
	}
	if total == 0 {
		return nil
	}
	out := make([]Rule, 0, total)
	seen := make(map[string]bool, total)
	for _, l := range lists {
		for _, r := range l {
			if len(r.Needle) < MinSecretLen {
				continue
			}
			key := string(r.Needle)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, Rule{
				Needle: bytes.Clone(r.Needle),
				With:   bytes.Clone(r.With),
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].Needle) > len(out[j].Needle) })
	return out
}

// ClearRules overwrites every secret needle in rules and clears the slice.
func ClearRules(rules []Rule) {
	for i := range rules {
		clear(rules[i].Needle)
		rules[i].Needle = nil
		rules[i].With = nil
	}
	clear(rules)
}

// Values replaces each rule needle in b in order and counts the replacements.
func Values(b []byte, rules []Rule) ([]byte, int) {
	if len(b) == 0 || len(rules) == 0 {
		return b, 0
	}
	n := 0
	for _, r := range rules {
		if len(r.Needle) == 0 {
			continue
		}
		if c := bytes.Count(b, r.Needle); c > 0 {
			b = bytes.ReplaceAll(b, r.Needle, r.With)
			n += c
		}
	}
	return b, n
}

// Text replaces literal secret rules and well-known token shapes in b.
func Text(b []byte, rules []Rule) ([]byte, int) {
	b, n1 := Values(b, rules)
	b, n2 := TokenShapes(b)
	return b, n1 + n2
}

// EscapedForms returns v in its raw form plus URL-escaped (query and path,
// upper- and lower-case percent-hex), slog-quoted and JSON-escaped forms, once
// and twice escaped (for text written through slog and then wrapped in JSON).
func EscapedForms(v string) []string {
	if len(v) < MinSecretLen {
		return nil
	}
	bases := baseForms(v)
	var out []string
	seen := make(map[string]bool, len(bases)*6)
	add := func(s string) {
		if len(s) >= MinSecretLen && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, base := range bases {
		add(base)
		q1 := quoteInner(base)
		j1 := jsonInner(base)
		add(q1)
		add(j1)
		add(quoteInner(q1))
		add(jsonInner(q1))
		add(quoteInner(j1))
		add(jsonInner(j1))
	}
	return out
}

func baseForms(v string) []string {
	var out []string
	seen := make(map[string]bool, 8)
	addBase := func(s string) {
		if len(s) < MinSecretLen || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
		qe := url.QueryEscape(s)
		for _, u := range []string{qe, lowerPercentHex(qe), url.PathEscape(s), lowerPercentHex(url.PathEscape(s))} {
			if len(u) >= MinSecretLen && !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	addBase(v)
	if strings.Contains(v, "\n") {
		for _, line := range strings.Split(v, "\n") {
			line = strings.TrimSpace(line)
			if len(line) < minMultilineLineLen || strings.HasPrefix(line, "-----") {
				continue
			}
			addBase(line)
		}
	}
	return out
}

func quoteInner(s string) string {
	return strings.TrimSuffix(strings.TrimPrefix(strconv.Quote(s), `"`), `"`)
}

func jsonInner(s string) string {
	j, err := json.Marshal(s)
	if err != nil || len(j) < 2 {
		return s
	}
	return string(j[1 : len(j)-1])
}

func lowerPercentHex(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte('%')
			b.WriteByte(toLowerASCII(s[i+1]))
			b.WriteByte(toLowerASCII(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func toLowerASCII(c byte) byte {
	if c >= 'A' && c <= 'F' {
		return c + ('a' - 'A')
	}
	return c
}
