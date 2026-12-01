package engine

import (
	"fmt"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
)

// validatePolicyLayerRules validates layer_key rules, [lock], profile
// references and sandbox rules in named layers of config.toml
// (isolation spec 8.2, cli-spec 13.3).
func validatePolicyLayerRules(abbrev string, s client.Settings, ins *client.TOMLInspection) []ConfigFinding {
	var out []ConfigFinding
	// Top-level all-sessions layer cannot hold sandbox.host (spec 18.2, 18.8).
	if client.HasHostRuleValue(s.Sandbox.Host) {
		out = append(out, hostRuleLayerFinding(abbrev, ins.Pos("sandbox", "host"),
			"sandbox.host cannot go in the layer for all sessions, because host default sets that host"))
	}
	out = append(out, validateProfileRef(abbrev, "sandbox", s.Sandbox.Profile, ins.Pos("sandbox", "profile"), s.Profiles)...)
	if s.Lock != nil {
		out = append(out, validateLockSectionWith(abbrev, "lock",
			"sandbox.host cannot go in [lock], because the invoker always picks the host",
			s.Lock, func(parts ...string) client.ConfigPos {
				return ins.Pos(append([]string{"lock"}, parts...)...)
			})...)
	}

	out = append(out, validateNamedPolicyLayers(abbrev, "profiles", s.Profiles, s.Profiles, s.Secrets, ins)...)
	out = append(out, validateNamedPolicyLayers(abbrev, "repos", s.Repos, s.Profiles, s.Secrets, ins)...)
	return out
}

func validateNamedPolicyLayers(abbrev, section string, layers, profiles map[string]client.PolicyLayer, secrets map[string]any, ins *client.TOMLInspection) []ConfigFinding {
	if len(layers) == 0 {
		return nil
	}
	names := make([]string, 0, len(layers))
	for name := range layers {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []ConfigFinding
	for _, name := range names {
		l := layers[name]
		prefix := []string{section, name}
		label := section + "." + name
		ruleLabel := "profile " + name
		if section == "repos" {
			label = fmt.Sprintf("repos.%q", name)
			ruleLabel = name
			if err := client.ValidateRepoPattern(name); err != nil {
				out = append(out, badValueFinding(abbrev, ins.Pos(section, name), err.Error(), nil))
			}
		}
		if l.Lock != nil {
			out = append(out, layerKeyFinding(abbrev, ins.Pos(section, name, "lock"),
				"["+label+".lock] is not allowed; locks belong in [lock] or [host.lock]"))
		}
		if section == "profiles" {
			if l.Sandbox.Profile != "" {
				out = append(out, layerKeyFinding(abbrev, ins.Pos(section, name, "sandbox", "profile"),
					label+".sandbox.profile is not allowed inside a profile"))
			}
		} else {
			out = append(out, validateProfileRef(abbrev, label+".sandbox", l.Sandbox.Profile, ins.Pos(section, name, "sandbox", "profile"), profiles)...)
		}
		out = append(out, validateHostRuleValue(abbrev, ruleLabel, l.Sandbox.Host, ins.Pos(section, name, "sandbox", "host"))...)
		sbPath := append(append([]string(nil), prefix...), "sandbox")
		out = append(out, validatePolicyLayerSandbox(abbrev, label+".sandbox", l.Sandbox, secrets, ins, sbPath)...)
	}
	return out
}

func validateProfileRef(abbrev, label, v string, pos client.ConfigPos, profiles map[string]client.PolicyLayer) []ConfigFinding {
	if v == "" {
		return nil
	}
	if _, ok := profiles[v]; ok {
		return nil
	}
	known := make([]string, 0, len(profiles))
	for k := range profiles {
		known = append(known, k)
	}
	sort.Strings(known)
	return []ConfigFinding{badValueFinding(abbrev, pos,
		fmt.Sprintf(`%s.profile references unknown profile %q`, label, v),
		suggestStrings(v, known))}
}

// validateHostPolicyLayers validates [host.sandbox] layer keys, [host.network],
// [host.classifier] and [host.lock] in hosts.toml.
func validateHostPolicyLayers(abbrev string, idx int, h client.Host, profiles map[string]client.PolicyLayer, ins *client.TOMLInspection) []ConfigFinding {
	var out []ConfigFinding
	label := hostLabel(h, idx)
	if h.Sandbox != nil {
		if client.HasHostRuleValue(h.Sandbox.Host) {
			out = append(out, layerKeyFinding(abbrev, ins.HostPos(idx, "sandbox", "host"),
				fmt.Sprintf(`host %q sandbox.host is only allowed in a profile or [repos."<origin>"] section`, label)))
		}
		if profiles != nil {
			out = append(out, validateProfileRef(abbrev, fmt.Sprintf("host %q sandbox", label), h.Sandbox.Profile, ins.HostPos(idx, "sandbox", "profile"), profiles)...)
		}
	}
	if h.Network != nil {
		out = append(out, validateHostNetworkRules(abbrev, idx, label, "network", h.Network, ins)...)
	}
	if h.Classifier != nil {
		out = append(out, validateClassifierSettings(abbrev, api.ClassifierConfig{}, client.ClassifierSettingsToAPI(h.Classifier), "", func(key string) client.ConfigPos {
			return ins.HostPos(idx, "classifier", key)
		})...)
	}
	if h.Lock != nil {
		out = append(out, validateLockSectionWith(abbrev, fmt.Sprintf("host %q lock", label),
			fmt.Sprintf("host %q lock.sandbox.host cannot go in [host.lock], because the invoker always picks the host", label),
			h.Lock, func(parts ...string) client.ConfigPos {
				return ins.HostPos(idx, append([]string{"lock"}, parts...)...)
			})...)
	}
	return out
}

func validateHostNetworkRules(abbrev string, idx int, label, tbl string, nw *client.PolicyNetwork, ins *client.TOMLInspection) []ConfigFinding {
	var out []ConfigFinding
	if v := nw.Unknown; v != "" && v != "deny" && v != "ask" && v != "allow" && v != "classify" {
		out = append(out, badValueFinding(abbrev, ins.HostPos(idx, tbl, "unknown"),
			fmt.Sprintf(`host %q %s.unknown must be "deny", "ask", "allow" or "classify", not %q`, label, tbl, v),
			suggestStrings(v, []string{"deny", "ask", "allow", "classify"})))
	}
	if v := nw.Hold; v != "" {
		if _, _, err := api.ParseNetworkHold(v); err != nil {
			out = append(out, badValueFinding(abbrev, ins.HostPos(idx, tbl, "hold"),
				fmt.Sprintf("host %q %s.hold: %s", label, tbl, strings.TrimSuffix(api.NetworkHoldMessage(v), ".")), nil))
		}
	}
	if v := nw.AskOpen; v != "" {
		if _, _, err := api.ParseNetworkAskOpen(v); err != nil {
			out = append(out, badValueFinding(abbrev, ins.HostPos(idx, tbl, "ask_open"),
				fmt.Sprintf("host %q %s.ask_open: %s", label, tbl, strings.TrimSuffix(api.NetworkAskOpenMessage(v), ".")), nil))
		}
	}
	out = append(out, validateNetworkBudgetsAndAge(abbrev, nw.MinReleaseAge, nw.ModelBudget, nw.UploadBudget, func(key string) client.ConfigPos {
		return ins.HostPos(idx, tbl, key)
	})...)
	out = append(out, validateNetworkList(abbrev, nw.Allow, false, ins.HostPos(idx, tbl, "allow"))...)
	out = append(out, validateNetworkList(abbrev, nw.Deny, true, ins.HostPos(idx, tbl, "deny"))...)
	out = append(out, validatePushList(abbrev, nw.Push, ins.HostPos(idx, tbl, "push"))...)
	out = append(out, validateModelTools(abbrev, nw.ModelTools, func(host string) client.ConfigPos {
		return ins.HostPos(idx, tbl, "model_tools", host)
	})...)
	return out
}

func validateLockSectionWith(abbrev, label, hostRuleMsg string, lk *client.LockSettings, posOf func(...string) client.ConfigPos) []ConfigFinding {
	var out []ConfigFinding
	for _, d := range lk.Deny {
		if _, err := grant.CheckHost(d, true, true); err != nil {
			out = append(out, badValueFinding(abbrev, posOf("deny"), label+".deny: "+err.Error(), nil))
		}
	}
	if lk.Sandbox != nil {
		out = append(out, validateLockSandboxSection(abbrev, label, hostRuleMsg, lk.Sandbox, posOf)...)
	}
	if lk.Network != nil {
		if v := lk.Network.Unknown; v != "" && v != "deny" && v != "ask" && v != "allow" && v != "classify" {
			out = append(out, badValueFinding(abbrev, posOf("network", "unknown"),
				fmt.Sprintf(`%s.network.unknown must be "deny", "ask", "allow" or "classify", not %q`, label, v),
				suggestStrings(v, []string{"deny", "ask", "allow", "classify"})))
		}
		for _, d := range lk.Network.Deny {
			if _, err := grant.CheckHost(d, true, true); err != nil {
				out = append(out, badValueFinding(abbrev, posOf("network", "deny"), label+".network.deny: "+err.Error(), nil))
			}
		}
		var mb int64
		if lk.Network.ModelBudget != nil {
			mb = *lk.Network.ModelBudget
		}
		out = append(out, validateNetworkBudgetsAndAge(abbrev, lk.Network.MinReleaseAge, mb, lk.Network.UploadBudget, func(key string) client.ConfigPos {
			return posOf("network", key)
		})...)
	}
	if lk.Classifier != nil {
		out = append(out, validateClassifierSettings(abbrev, api.ClassifierConfig{}, client.ClassifierSettingsToAPI(lk.Classifier), "", func(key string) client.ConfigPos {
			return posOf("classifier", key)
		})...)
	}
	return out
}

func validateLockSandboxSection(abbrev, label, hostRuleMsg string, sb *client.LockSandboxSettings, posOf func(...string) client.ConfigPos) []ConfigFinding {
	var out []ConfigFinding
	if client.HasHostRuleValue(sb.Host) {
		out = append(out, hostRuleLayerFinding(abbrev, posOf("sandbox", "host"), hostRuleMsg))
	}
	if v := sb.Wall; v != "" && v != "none" && v != "process" && v != "gvisor" && v != "microvm" {
		out = append(out, badValueFinding(abbrev, posOf("sandbox", "wall"),
			fmt.Sprintf(`%s.sandbox.wall must be "none", "process", "gvisor" or "microvm", not %q`, label, v),
			suggestStrings(v, []string{"none", "process", "gvisor", "microvm"})))
	}
	if v := sb.Preset; v != "" {
		if _, err := api.ParseSandboxPreset(v); err != nil {
			pos := posOf("sandbox", "preset")
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "sandbox_preset_invalid",
				Message:     strings.TrimSuffix(api.SandboxPresetMessage(v), "."),
				Suggestions: suggestStrings(v, []string{"locked", "balanced", "open"}),
			})
		}
	}
	if v := sb.System; v != "" {
		if _, err := api.ParseSandboxSystem(v); err != nil {
			pos := posOf("sandbox", "system")
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "system_invalid",
				Message:     strings.TrimSuffix(api.SandboxSystemMessage(v), "."),
				Suggestions: suggestStrings(v, []string{api.SandboxSystemReset, api.SandboxSystemKeep}),
			})
		}
	}
	if v := sb.Paste; v != "" && v != "images-and-pdf" && v != "any" {
		out = append(out, badValueFinding(abbrev, posOf("sandbox", "paste"),
			fmt.Sprintf(`%s.sandbox.paste must be "images-and-pdf" or "any", not %q`, label, v),
			suggestStrings(v, []string{"images-and-pdf", "any"})))
	}
	if v := sb.PackageManagers; v != "" {
		if _, err := api.ParsePackageManagers(v); err != nil {
			pos := posOf("sandbox", "package_managers")
			out = append(out, ConfigFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "package_level_invalid",
				Message:     strings.TrimSuffix(api.PackageLevelMessage(v), "."),
				Suggestions: suggestStrings(v, []string{api.PackageLevelGuarded, api.PackageLevelStrict, api.PackageLevelOff}),
			})
		}
	}
	if sb.Checkpoints != nil {
		if err := api.CheckCheckpoints(*sb.Checkpoints); err != nil {
			out = append(out, badValueFinding(abbrev, posOf("sandbox", "checkpoints"),
				label+".sandbox.checkpoints: "+err.Error(), nil))
		}
	}
	return out
}

func layerKeyFinding(abbrev string, pos client.ConfigPos, msg string) ConfigFinding {
	return ConfigFinding{
		Path:     abbrev,
		Line:     pos.Line,
		Column:   pos.Column,
		Severity: "error",
		Code:     "layer_key",
		Message:  msg,
	}
}

func badValueFinding(abbrev string, pos client.ConfigPos, msg string, sugg []string) ConfigFinding {
	return ConfigFinding{
		Path:        abbrev,
		Line:        pos.Line,
		Column:      pos.Column,
		Severity:    "error",
		Code:        "bad_value",
		Message:     msg,
		Suggestions: sugg,
	}
}
