package agents

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/pelletier/go-toml/v2"
)

// Screen rules read an agent's visible screen to tell whether it is working or
// waiting for the user. They are data, one TOML file per agent, so they can be
// fixed without code when an agent changes its wording.
//
// A rule has a state ("working", "needs_input" or "idle"), a priority (higher
// first), a region and conditions. The first rule whose conditions hold wins.
//
// Regions: "title" (the window title), "screen" (every line), "bottom:N" and
// "top:N" (the last or first N non-empty lines).
//
// Conditions: contains (every string must appear, ignoring case), regex (any
// pattern matches the region), line_regex (any pattern matches any line),
// any (at least one sub-condition holds) and not (no sub-condition holds).

//go:embed rules/*.toml
var ruleFiles embed.FS

// Condition is a test on a region's text.
type Condition struct {
	Contains  []string    `toml:"contains"`
	Regex     []string    `toml:"regex"`
	LineRegex []string    `toml:"line_regex"`
	Any       []Condition `toml:"any"`
	Not       []Condition `toml:"not"`

	containsLower []string
	re            []*regexp.Regexp
	lineRe        []*regexp.Regexp
}

// Rule is one screen rule.
type Rule struct {
	ID       string `toml:"id"`
	State    string `toml:"state"`
	Priority int    `toml:"priority"`
	Region   string `toml:"region"`
	Condition
}

type ruleFile struct {
	Agent string `toml:"agent"`
	Rules []Rule `toml:"rules"`
}

// Screen is what the rules look at.
type Screen struct {
	Title string
	Lines []string
}

var (
	rulesOnce sync.Once
	rules     map[string][]Rule
	errRules  error
)

// LoadRules parses the embedded rule files once and returns a defensive copy.
func LoadRules() (map[string][]Rule, error) {
	all, err := loadRulesCached()
	if err != nil {
		return nil, err
	}
	return cloneRuleMap(all), nil
}

func loadRulesCached() (map[string][]Rule, error) {
	rulesOnce.Do(func() {
		rules, errRules = loadRulesFromFS(ruleFiles)
	})
	return rules, errRules
}

func loadRulesFromFS(fsys fs.FS) (map[string][]Rule, error) {
	loaded := map[string][]Rule{}
	entries, err := fs.ReadDir(fsys, "rules")
	if err != nil {
		return nil, fmt.Errorf("read embedded agent rules dir: %w", err)
	}
	for _, e := range entries {
		b, err := fs.ReadFile(fsys, "rules/"+e.Name())
		if err != nil {
			return nil, fmt.Errorf("read agent rules %s: %w", e.Name(), err)
		}
		var f ruleFile
		dec := toml.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&f); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		for i := range f.Rules {
			if err := validateRuleMetadata(f.Rules[i]); err != nil {
				return nil, fmt.Errorf("%s rule %s: %w", e.Name(), f.Rules[i].ID, err)
			}
			if err := f.Rules[i].compile(); err != nil {
				return nil, fmt.Errorf("%s rule %s: %w", e.Name(), f.Rules[i].ID, err)
			}
		}
		sort.SliceStable(f.Rules, func(i, j int) bool { return f.Rules[i].Priority > f.Rules[j].Priority })
		loaded[f.Agent] = f.Rules
	}
	return loaded, nil
}

func validateRuleMetadata(r Rule) error {
	switch r.State {
	case "working", "needs_input", "idle":
	default:
		return fmt.Errorf("invalid state %q", r.State)
	}
	if _, _, ok := parseRegion(r.Region); !ok {
		return fmt.Errorf("invalid region %q", r.Region)
	}
	return nil
}

func parseRegion(name string) (kind string, count int, ok bool) {
	switch name {
	case "", "screen", "title":
		return name, 0, true
	}
	kind, rawCount, hasColon := strings.Cut(name, ":")
	if !hasColon || (kind != "bottom" && kind != "top") || rawCount == "" || strings.TrimSpace(rawCount) != rawCount {
		return "", 0, false
	}
	n, err := strconv.Atoi(rawCount)
	if err != nil || n < 0 {
		return "", 0, false
	}
	return kind, n, true
}

func cloneRuleMap(src map[string][]Rule) map[string][]Rule {
	out := make(map[string][]Rule, len(src))
	for k, list := range src {
		cp := make([]Rule, len(list))
		for i, r := range list {
			r.Condition = cloneCondition(r.Condition)
			cp[i] = r
		}
		out[k] = cp
	}
	return out
}

func cloneCondition(c Condition) Condition {
	out := Condition{
		Contains:      slices.Clone(c.Contains),
		Regex:         slices.Clone(c.Regex),
		LineRegex:     slices.Clone(c.LineRegex),
		containsLower: slices.Clone(c.containsLower),
		re:            slices.Clone(c.re),
		lineRe:        slices.Clone(c.lineRe),
	}
	if len(c.Any) > 0 {
		out.Any = make([]Condition, len(c.Any))
		for i, sub := range c.Any {
			out.Any[i] = cloneCondition(sub)
		}
	}
	if len(c.Not) > 0 {
		out.Not = make([]Condition, len(c.Not))
		for i, sub := range c.Not {
			out.Not[i] = cloneCondition(sub)
		}
	}
	return out
}

func (c *Condition) compile() error {
	if len(c.Contains) > 0 {
		c.containsLower = make([]string, len(c.Contains))
		for i, s := range c.Contains {
			c.containsLower[i] = strings.ToLower(s)
		}
	}
	for _, p := range c.Regex {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("regex %q: %w", p, err)
		}
		c.re = append(c.re, re)
	}
	for _, p := range c.LineRegex {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("line regex %q: %w", p, err)
		}
		c.lineRe = append(c.lineRe, re)
	}
	for i := range c.Any {
		if err := c.Any[i].compile(); err != nil {
			return err
		}
	}
	for i := range c.Not {
		if err := c.Not[i].compile(); err != nil {
			return err
		}
	}
	return nil
}

// Detect returns the state the agent's screen shows, and the rule that said so.
// ok is false when no rule matched, or the agent has no rules. Embedded rules
// are compile-time static data verified by TestRulesLoad; if loading ever fails,
// Detect returns no match rather than panicking on the holder poll path.
func Detect(kind string, s Screen) (state, rule string, ok bool) {
	all, err := loadRulesCached()
	if err != nil {
		return "", "", false
	}
	kindRules := all[kind]
	if len(kindRules) == 0 {
		return "", "", false
	}
	sr := screenRegions{s: s}
	var (
		cachedRegion string
		cachedReady  bool
		view         regionView
	)
	for i := range kindRules {
		r := &kindRules[i]
		if !cachedReady || r.Region != cachedRegion {
			lines := sr.lines(r.Region)
			view = regionView{lines: lines, text: strings.Join(lines, "\n")}
			cachedRegion = r.Region
			cachedReady = true
		}
		if r.holds(&view) {
			return r.State, r.ID, true
		}
	}
	return "", "", false
}

type regionView struct {
	lines      []string
	text       string
	lower      string
	lowerBuilt bool
}

func (v *regionView) lowerText() string {
	if !v.lowerBuilt {
		v.lower = strings.ToLower(v.text)
		v.lowerBuilt = true
	}
	return v.lower
}

type screenRegions struct {
	s             Screen
	nonEmpty      []string
	nonEmptyBuilt bool
	titleBuf      [1]string
}

func (sr *screenRegions) lines(name string) []string {
	if name == "title" {
		sr.titleBuf[0] = sr.s.Title
		return sr.titleBuf[:]
	}
	if name == "" || name == "screen" {
		return sr.s.Lines
	}
	kind, count, ok := parseRegion(name)
	if !ok {
		return nil
	}
	nonEmpty := sr.nonEmptyLines()
	if kind == "bottom" {
		if count > 0 && count < len(nonEmpty) {
			return nonEmpty[len(nonEmpty)-count:]
		}
		return nonEmpty
	}
	if count > 0 && count < len(nonEmpty) {
		return nonEmpty[:count]
	}
	return nonEmpty
}

func (sr *screenRegions) nonEmptyLines() []string {
	if !sr.nonEmptyBuilt {
		sr.nonEmptyBuilt = true
		for _, l := range sr.s.Lines {
			if strings.TrimSpace(l) != "" {
				sr.nonEmpty = append(sr.nonEmpty, l)
			}
		}
	}
	return sr.nonEmpty
}

func (c *Condition) holds(v *regionView) bool {
	if len(c.Contains) > 0 {
		lower := v.lowerText()
		targets := c.containsLower
		if len(targets) != len(c.Contains) {
			for _, s := range c.Contains {
				if !strings.Contains(lower, strings.ToLower(s)) {
					return false
				}
			}
		} else {
			for _, s := range targets {
				if !strings.Contains(lower, s) {
					return false
				}
			}
		}
	}
	if len(c.re) > 0 && !anyMatch(c.re, v.text) {
		return false
	}
	if len(c.lineRe) > 0 && !slices.ContainsFunc(v.lines, func(l string) bool { return anyMatch(c.lineRe, l) }) {
		return false
	}
	if len(c.Any) > 0 && !slices.ContainsFunc(c.Any, func(a Condition) bool { return a.holds(v) }) {
		return false
	}
	return !slices.ContainsFunc(c.Not, func(n Condition) bool { return n.holds(v) })
}

// anyMatch reports whether one of res matches s.
func anyMatch(res []*regexp.Regexp, s string) bool {
	return slices.ContainsFunc(res, func(re *regexp.Regexp) bool { return re.MatchString(s) })
}
