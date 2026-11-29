package egress

import (
	"errors"
	"fmt"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/grant"
)

func builtinPresets() (map[Preset][]rule, error) {
	rmap, err := grant.PresetNetRules()
	if err != nil {
		return nil, err
	}
	out := make(map[Preset][]rule, len(rmap))
	for name, rules := range rmap {
		out[Preset(name)] = rules
	}
	return out, nil
}

// PresetHosts returns the built-in allowed hosts for preset p from the shared
// presets.toml table in internal/grant.
func PresetHosts(p Preset) []string {
	return grant.PresetHosts(string(p))
}

func formatPolicyTOMLError(err error) error {
	var sme *toml.StrictMissingError
	if errors.As(err, &sme) {
		keys := make([]string, 0, len(sme.Errors))
		for _, e := range sme.Errors {
			k := strings.Join(e.Key(), ".")
			if line, col := e.Position(); line > 0 {
				keys = append(keys, fmt.Sprintf("%s (line %d, column %d)", k, line, col))
			} else {
				keys = append(keys, k)
			}
		}
		return fmt.Errorf("egress: unknown policy key %q. Try: remove it or check %s config check", strings.Join(keys, ", "), brand.Name)
	}
	var de *toml.DecodeError
	if errors.As(err, &de) {
		msg := strings.TrimPrefix(de.Error(), "toml: ")
		if line, col := de.Position(); line > 0 {
			return fmt.Errorf("egress: parse policy TOML at line %d, column %d: %s. Try: check the TOML syntax in the session policy", line, col, msg)
		}
		return fmt.Errorf("egress: parse policy TOML: %s. Try: check the TOML syntax in the session policy", msg)
	}
	return fmt.Errorf("egress: parse policy TOML: %w. Try: check the TOML syntax in the session policy", err)
}

func compileAgentEgress(kind string) ([]rule, error) {
	if kind == "" {
		return nil, nil
	}
	a, ok := agents.Find(kind)
	if !ok {
		return nil, fmt.Errorf("egress: unknown agent %q. Try: check %s agents", kind, brand.Name)
	}
	out := make([]rule, 0, len(a.Egress))
	for _, entry := range a.Egress {
		host := entry
		if i := strings.IndexByte(host, '/'); i >= 0 {
			host = host[:i]
		}
		r, err := parseRule(host, false)
		if err != nil {
			return nil, fmt.Errorf("egress: agent %q host %q: %w", kind, entry, err)
		}
		out = append(out, r)
	}
	return out, nil
}
