package engine

import (
	"fmt"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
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
			s.Lock, s.Network.Unknown, client.SettingsClassifier(s), true, func(parts ...string) client.ConfigPos {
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
func validateHostPolicyLayers(abbrev string, idx int, h client.Host, hctx hostCheckContext, ins *client.TOMLInspection) []ConfigFinding {
	var out []ConfigFinding
	label := hostLabel(h, idx)
	if h.Sandbox != nil {
		if client.HasHostRuleValue(h.Sandbox.Host) {
			out = append(out, layerKeyFinding(abbrev, ins.HostPos(idx, "sandbox", "host"),
				fmt.Sprintf(`host %q sandbox.host is only allowed in a profile or [repos."<origin>"] section`, label)))
		}
		if hctx.checkProfiles {
			out = append(out, validateProfileRef(abbrev, fmt.Sprintf("host %q sandbox", label), h.Sandbox.Profile, ins.HostPos(idx, "sandbox", "profile"), hctx.profiles)...)
		}
	}
	hostUnknown := ""
	if h.Network != nil {
		hostUnknown = h.Network.Unknown
		out = append(out, validateNetworkPolicyFields(abbrev, networkPolicyFields{
			Unknown:       h.Network.Unknown,
			Hold:          h.Network.Hold,
			AskOpen:       h.Network.AskOpen,
			MinReleaseAge: h.Network.MinReleaseAge,
			ModelBudget:   h.Network.ModelBudget,
			UploadBudget:  h.Network.UploadBudget,
			Allow:         h.Network.Allow,
			Deny:          h.Network.Deny,
			Push:          h.Network.Push,
			ModelTools:    h.Network.ModelTools,
		}, func(keys ...string) client.ConfigPos {
			return ins.HostPos(idx, append([]string{"network"}, keys...)...)
		})...)
	}
	hostEffUnknown := hostUnknown
	if hostEffUnknown == "" {
		hostEffUnknown = hctx.baseUnknown
	}
	if h.Classifier != nil {
		eff := ""
		if hctx.settingsKnown {
			eff = hostEffUnknown
		}
		out = append(out, validateClassifierSettings(abbrev, hctx.baseCls, client.ClassifierSettingsToAPI(h.Classifier), eff, func(key string) client.ConfigPos {
			return ins.HostPos(idx, "classifier", key)
		})...)
	} else if hctx.settingsKnown && isClassifyUnknown(hostUnknown) {
		out = append(out, validateClassifierSettings(abbrev, hctx.baseCls, api.ClassifierConfig{}, hostUnknown, func(string) client.ConfigPos {
			return ins.HostPos(idx, "network", "unknown")
		})...)
	}
	if h.Lock != nil {
		hostBaseCls := client.MergeClassifierConfig(hctx.baseCls, client.ClassifierSettingsToAPI(h.Classifier))
		out = append(out, validateLockSectionWith(abbrev, fmt.Sprintf("host %q lock", label),
			fmt.Sprintf("host %q lock.sandbox.host cannot go in [host.lock], because the invoker always picks the host", label),
			h.Lock, hostEffUnknown, hostBaseCls, hctx.settingsKnown, func(parts ...string) client.ConfigPos {
				return ins.HostPos(idx, append([]string{"lock"}, parts...)...)
			})...)
	}
	return out
}

func validateLockSectionWith(
	abbrev, label, hostRuleMsg string,
	lk *client.LockSettings,
	baseUnknown string,
	baseCls api.ClassifierConfig,
	settingsKnown bool,
	posOf func(...string) client.ConfigPos,
) []ConfigFinding {
	var out []ConfigFinding
	out = append(out, validateNetworkList(abbrev, lk.Deny, true, posOf("deny"))...)
	if lk.Sandbox != nil {
		out = append(out, validateLockSandboxSection(abbrev, label, hostRuleMsg, lk.Sandbox, posOf)...)
	}
	lockUnknown := ""
	if lk.Network != nil {
		lockUnknown = lk.Network.Unknown
		out = append(out, validateNetworkUnknownValue(abbrev, lk.Network.Unknown, posOf("network", "unknown"))...)
		out = append(out, validateNetworkList(abbrev, lk.Network.Deny, true, posOf("network", "deny"))...)
		var mb int64
		if lk.Network.ModelBudget != nil {
			mb = *lk.Network.ModelBudget
		}
		out = append(out, validateNetworkBudgetsAndAge(abbrev, lk.Network.MinReleaseAge, mb, lk.Network.UploadBudget, func(key string) client.ConfigPos {
			return posOf("network", key)
		})...)
	}
	lockEffUnknown := lockUnknown
	if lockEffUnknown == "" {
		lockEffUnknown = baseUnknown
	}
	if lk.Classifier != nil {
		eff := ""
		if settingsKnown {
			eff = lockEffUnknown
		}
		out = append(out, validateClassifierSettings(abbrev, baseCls, client.ClassifierSettingsToAPI(lk.Classifier), eff, func(key string) client.ConfigPos {
			return posOf("classifier", key)
		})...)
	} else if settingsKnown && isClassifyUnknown(lockUnknown) {
		out = append(out, validateClassifierSettings(abbrev, baseCls, api.ClassifierConfig{}, lockUnknown, func(string) client.ConfigPos {
			return posOf("network", "unknown")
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
