package classify

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/egress/rules"
)

type classifyFile struct {
	Hosts []hostEntry `toml:"hosts"`
	Paths []pathEntry `toml:"paths"`
}

type hostEntry struct {
	Host     string `toml:"host"`
	Category string `toml:"category"`
	Reason   string `toml:"reason"`
	Source   string `toml:"source"`
}

type pathEntry struct {
	Host    string   `toml:"host"`
	Methods []string `toml:"methods"`
	Path    string   `toml:"path"`
	Reason  string   `toml:"reason"`
	Source  string   `toml:"source"`
}

type compiledHostRule struct {
	raw      string
	wildcard bool
	host     string
	reason   string
}

type compiledPathRule struct {
	host    string
	methods map[string]bool
	path    string
	reason  string
}

// RuleSet holds the compiled Step 2 fixed-deny tables from rules/classify.toml.
type RuleSet struct {
	hosts     []compiledHostRule
	paths     []compiledPathRule
	pathHosts map[string]bool
}

var (
	defaultRulesOnce sync.Once
	defaultRulesVal  *RuleSet
	errDefaultRules  error
)

// DefaultRules returns the compiled embedded rules/classify.toml RuleSet.
func DefaultRules() (*RuleSet, error) {
	defaultRulesOnce.Do(func() {
		defaultRulesVal, errDefaultRules = LoadRules(rules.ClassifyTOML())
	})
	return defaultRulesVal, errDefaultRules
}

// LoadRules parses and compiles a classify.toml document.
func LoadRules(raw []byte) (*RuleSet, error) {
	var cf classifyFile
	if err := toml.Unmarshal(raw, &cf); err != nil {
		return nil, fmt.Errorf("classify: decode rules: %w", err)
	}
	rs := &RuleSet{
		hosts:     make([]compiledHostRule, 0, len(cf.Hosts)),
		paths:     make([]compiledPathRule, 0, len(cf.Paths)),
		pathHosts: make(map[string]bool, len(cf.Paths)),
	}
	for _, h := range cf.Hosts {
		pat := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h.Host), "."))
		if pat == "" {
			return nil, errors.New("classify: empty host entry in classify.toml")
		}
		if strings.TrimSpace(h.Source) == "" {
			return nil, fmt.Errorf("classify: host entry %q missing source link", h.Host)
		}
		cr := compiledHostRule{raw: pat, reason: strings.TrimSpace(h.Reason)}
		if suffix, ok := strings.CutPrefix(pat, "*."); ok {
			cr.wildcard = true
			cr.host = suffix
		} else {
			cr.host = pat
		}
		if cr.reason == "" {
			cr.reason = "refused by built-in exfiltration list"
		}
		rs.hosts = append(rs.hosts, cr)
	}
	for _, p := range cf.Paths {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Host), "."))
		pat := strings.TrimSpace(p.Path)
		if host == "" || pat == "" {
			return nil, fmt.Errorf("classify: invalid path entry %+v in classify.toml", p)
		}
		if strings.TrimSpace(p.Source) == "" {
			return nil, fmt.Errorf("classify: path entry %q %q missing source link", p.Host, p.Path)
		}
		methods := make(map[string]bool, len(p.Methods))
		for _, m := range p.Methods {
			if mu := strings.ToUpper(strings.TrimSpace(m)); mu != "" {
				methods[mu] = true
			}
		}
		reason := strings.TrimSpace(p.Reason)
		if reason == "" {
			reason = "refused by built-in exfiltration path list"
		}
		rs.paths = append(rs.paths, compiledPathRule{
			host: host, methods: methods, path: pat, reason: reason,
		})
		rs.pathHosts[host] = true
	}
	return rs, nil
}

func normaliseRuleHost(rawHost string) string {
	if info, err := NormaliseHost(rawHost); err == nil && !info.IsIP {
		return info.ASCII
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawHost), "."))
}

// HasPathRule reports whether rs defines any path-scoped fixed deny for host.
// When true, TLS interception is needed to inspect paths even if the host is
// otherwise permitted (spec 7.8).
func (rs *RuleSet) HasPathRule(rawHost string) bool {
	if rs == nil {
		return false
	}
	return rs.pathHosts[normaliseRuleHost(rawHost)]
}

// FixedCheckResult describes a Step 2 fixed-check denial.
type FixedCheckResult struct {
	Step   string // "bare_ip", "exfil_host", "exfil_path", "lookalike", "dns_tunnel"
	Reason string
}

// Check runs all Step 2 fixed denies against a normalised HostInfo plus
// optional HTTP method and path (when intercepted or plain HTTP). It makes zero
// network calls.
func (rs *RuleSet) Check(info HostInfo, method, path string, allowedHosts []string) (FixedCheckResult, bool) {
	if info.IsIP {
		return FixedCheckResult{
			Step:   "bare_ip",
			Reason: "bare IP addresses are refused unless an explicit rule names them",
		}, true
	}
	if r, ok := rs.matchHost(info.ASCII); ok {
		return FixedCheckResult{Step: "exfil_host", Reason: r.reason}, true
	}
	if r, ok := rs.matchPath(info.ASCII, method, path); ok {
		return FixedCheckResult{Step: "exfil_path", Reason: r.reason}, true
	}
	if reason, ok := checkLookalike(info, allowedHosts); ok {
		return FixedCheckResult{Step: "lookalike", Reason: reason}, true
	}
	if reason, ok := checkDNSTunnel(info); ok {
		return FixedCheckResult{Step: "dns_tunnel", Reason: reason}, true
	}
	return FixedCheckResult{}, false
}

// CheckPath runs only the path-scoped fixed denies (used inside an intercepted
// TLS tunnel after the host itself was allowed).
func (rs *RuleSet) CheckPath(rawHost, method, path string) (FixedCheckResult, bool) {
	if rs == nil {
		return FixedCheckResult{}, false
	}
	if r, ok := rs.matchPath(normaliseRuleHost(rawHost), method, path); ok {
		return FixedCheckResult{Step: "exfil_path", Reason: r.reason}, true
	}
	return FixedCheckResult{}, false
}

func (rs *RuleSet) matchHost(host string) (compiledHostRule, bool) {
	if rs == nil {
		return compiledHostRule{}, false
	}
	for _, r := range rs.hosts {
		if !r.wildcard {
			if host == r.host {
				return r, true
			}
			continue
		}
		if strings.HasSuffix(host, "."+r.host) {
			return r, true
		}
	}
	return compiledHostRule{}, false
}

func (rs *RuleSet) matchPath(host, method, path string) (compiledPathRule, bool) {
	if rs == nil || path == "" {
		return compiledPathRule{}, false
	}
	cleanPath := SanitisePath(path)
	if cleanPath == "" {
		return compiledPathRule{}, false
	}
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	for _, r := range rs.paths {
		if host != r.host {
			continue
		}
		if len(r.methods) > 0 && !r.methods[upperMethod] {
			continue
		}
		if matchPathGlob(r.path, cleanPath) {
			return r, true
		}
	}
	return compiledPathRule{}, false
}

func matchPathGlob(pattern, canonPath string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(canonPath, prefix)
	}
	return canonPath == pattern
}
