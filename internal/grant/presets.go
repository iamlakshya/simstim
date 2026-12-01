package grant

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress/rules"
)

type presetsTOMLFile struct {
	Presets map[string]presetTOMLEntry `toml:"presets"`
}

type presetTOMLEntry struct {
	Description    string          `toml:"description"`
	AllowAllPublic bool            `toml:"allow_all_public"`
	Entries        []presetTOMLRow `toml:"entries"`
}

type presetTOMLRow struct {
	Host   string `toml:"host"`
	Source string `toml:"source"`
}

var (
	loadPresetsOnce sync.Once
	presetRuleMap   map[string][]NetRule
	presetHostMap   map[string][]string
	errLoadPresets  error
)

func loadBuiltinPresets() (map[string][]NetRule, map[string][]string, error) {
	loadPresetsOnce.Do(func() {
		var pf presetsTOMLFile
		dec := toml.NewDecoder(bytes.NewReader(rules.PresetsTOML()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&pf); err != nil {
			errLoadPresets = fmt.Errorf("egress: decode embedded presets: %w", err)
			return
		}
		rmap := make(map[string][]NetRule, len(pf.Presets))
		hmap := make(map[string][]string, len(pf.Presets))
		for name, pe := range pf.Presets {
			compiled := make([]NetRule, 0, len(pe.Entries))
			hosts := make([]string, 0, len(pe.Entries))
			for _, e := range pe.Entries {
				r, err := ParseNetRule(e.Host, false)
				if err != nil {
					errLoadPresets = fmt.Errorf("egress: preset %q entry %q: %w", name, e.Host, err)
					return
				}
				compiled = append(compiled, r)
				hosts = append(hosts, r.Raw)
			}
			rmap[name] = compiled
			hmap[name] = hosts
		}
		presetRuleMap = rmap
		presetHostMap = hmap
	})
	return presetRuleMap, presetHostMap, errLoadPresets
}

// PresetHosts returns the built-in allowed hosts for preset ("locked",
// "balanced", "open"), loaded from internal/egress/rules/presets.toml.
func PresetHosts(preset string) []string {
	_, hmap, err := loadBuiltinPresets()
	if err != nil {
		return nil
	}
	return slices.Clone(hmap[strings.ToLower(strings.TrimSpace(preset))])
}

// PresetNetRules returns the compiled built-in NetRules for every preset.
func PresetNetRules() (map[string][]NetRule, error) {
	rmap, _, err := loadBuiltinPresets()
	if err != nil {
		return nil, err
	}
	out := make(map[string][]NetRule, len(rmap))
	for k, v := range rmap {
		out[k] = slices.Clone(v)
	}
	return out, nil
}

// DefaultGatewayHosts returns the normalized set of model API hosts served
// only through the model gateway (decisions 0057 and 0060).
func DefaultGatewayHosts() (map[string]struct{}, error) {
	out := make(map[string]struct{}, len(agents.ModelHosts()))
	for _, h := range agents.ModelHosts() {
		norm, err := NormalizeNetHost(h)
		if err != nil {
			return nil, fmt.Errorf("egress: model host %q: %w", h, err)
		}
		out[norm] = struct{}{}
	}
	return out, nil
}

// GatewayDirectDenyHint returns the refusal reason for direct connections to a
// model gateway host.
func GatewayDirectDenyHint(host string) string {
	return fmt.Sprintf("%s: direct CONNECT to model host %s is not allowed; use the model gateway route. Try: send model requests through the sandbox's gateway base URL instead of direct CONNECT", brand.Name, host)
}
