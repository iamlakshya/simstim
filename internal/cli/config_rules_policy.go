package cli

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
)

// validatePolicyLayerRules validates layer_key rules, [classifier], [lock],
// profile references and extended sandbox/network/lock fields in config.toml
// that are not already checked by validatePackageSettings/validateSandboxSettings
// (isolation spec 8.2, cli-spec 13.3).
func validatePolicyLayerRules(abbrev string, s client.Settings, ins *client.TOMLInspection) []configFinding {
	var out []configFinding
	// Top-level all-sessions layer cannot hold sandbox.host (spec 18.2, 18.8).
	if client.HasHostRuleValue(s.Sandbox.Host) {
		out = append(out, hostRuleLayerFinding(abbrev, ins.Pos("sandbox", "host"),
			"sandbox.host cannot go in the layer for all sessions, because host default sets that host"))
	}
	out = append(out, validateProfileRef(abbrev, "sandbox", s.Sandbox.Profile, ins.Pos("sandbox", "profile"), s.Profiles)...)
	if s.Lock != nil {
		out = append(out, validateLockSection(abbrev, "lock", s.Lock, ins, []string{"lock"})...)
	}

	out = append(out, validateNamedPolicyLayers(abbrev, "profiles", s.Profiles, s.Profiles, ins)...)
	out = append(out, validateNamedPolicyLayers(abbrev, "repos", s.Repos, s.Profiles, ins)...)
	return out
}

func validateNamedPolicyLayers(abbrev, section string, layers, profiles map[string]client.PolicyLayer, ins *client.TOMLInspection) []configFinding {
	if len(layers) == 0 {
		return nil
	}
	names := make([]string, 0, len(layers))
	for name := range layers {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []configFinding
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
		out = append(out, validatePolicyLayerSandbox(abbrev, label+".sandbox", l.Sandbox, ins, sbPath)...)
	}
	return out
}

func validatePolicyLayerSandbox(abbrev, label string, sb client.PolicySandbox, ins *client.TOMLInspection, path []string) []configFinding {
	var out []configFinding
	posOf := func(k string) client.ConfigPos {
		p := append(append([]string(nil), path...), k)
		return ins.Pos(p...)
	}
	if v := sb.Wall; v != "" {
		if _, err := client.ParseWallSetting(v); err != nil {
			out = append(out, badValueFinding(abbrev, posOf("wall"),
				fmt.Sprintf(`%s.wall must be "auto", "none", "process", "gvisor" or "microvm", not %q`, label, v),
				suggestFromStrings(v, []string{"auto", "none", "process", "gvisor", "microvm"})))
		}
	}
	if v := sb.Paste; v != "" && v != "images-and-pdf" && v != "any" {
		out = append(out, badValueFinding(abbrev, posOf("paste"),
			fmt.Sprintf(`%s.paste must be "images-and-pdf" or "any", not %q`, label, v),
			suggestFromStrings(v, []string{"images-and-pdf", "any"})))
	}
	if v := sb.PackageManagers; v != "" {
		if _, err := api.ParsePackageManagers(v); err != nil {
			out = append(out, badValueFinding(abbrev, posOf("package_managers"),
				fmt.Sprintf(`%s.package_managers must be "guarded", "strict" or "off", not %q`, label, v),
				suggestFromStrings(v, []string{api.PackageLevelGuarded, api.PackageLevelStrict, api.PackageLevelOff})))
		}
	}
	if v := sb.CPMax; v != "" {
		if _, _, err := api.ParseCPMax(v); err != nil {
			out = append(out, badValueFinding(abbrev, posOf("cp_max"), label+".cp_max: "+err.Error(), nil))
		}
	}
	if v := sb.Memory; v != "" {
		if _, err := api.ParseMemoryMax(v); err != nil {
			out = append(out, badValueFinding(abbrev, posOf("memory"), label+".memory: "+err.Error(), nil))
		}
	}
	if v := sb.DiskMax; v != "" {
		if _, err := api.ParseByteSize(v, 1<<20); err != nil {
			out = append(out, badValueFinding(abbrev, posOf("disk_max"), label+".disk_max: "+err.Error(), nil))
		}
	}
	if sb.Checkpoints != nil {
		if err := api.CheckCheckpoints(*sb.Checkpoints); err != nil {
			out = append(out, badValueFinding(abbrev, posOf("checkpoints"), label+".checkpoints: "+err.Error(), nil))
		}
	}
	if v := sb.IdleStop; v != "" {
		if err := client.CheckIdleStop(v); err != nil {
			out = append(out, badValueFinding(abbrev, posOf("idle_stop"), label+".idle_stop: "+err.Error(), nil))
		}
	}
	if v := sb.MaxRun; v != "" {
		if _, err := api.ParseRunDuration(v); err != nil {
			out = append(out, badValueFinding(abbrev, posOf("max_run"), label+".max_run: "+err.Error(), nil))
		}
	}
	return out
}

func validateProfileRef(abbrev, label, v string, pos client.ConfigPos, profiles map[string]client.PolicyLayer) []configFinding {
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
	return []configFinding{badValueFinding(abbrev, pos,
		fmt.Sprintf(`%s.profile references unknown profile %q`, label, v),
		suggestFromStrings(v, known))}
}

// validateHostPolicyLayers validates [host.sandbox] layer keys, [host.network],
// [host.classifier] and [host.lock] in hosts.toml.
func validateHostPolicyLayers(abbrev string, idx int, h client.Host, ins *client.TOMLInspection) []configFinding {
	var out []configFinding
	label := hostLabel(h, idx)
	if h.Sandbox != nil {
		if client.HasHostRuleValue(h.Sandbox.Host) {
			out = append(out, layerKeyFinding(abbrev, ins.HostPos(idx, "sandbox", "host"),
				fmt.Sprintf(`host %q sandbox.host is only allowed in a profile or [repos."<origin>"] section`, label)))
		}
		if v := h.Sandbox.Preset; v != "" {
			if _, err := api.ParseSandboxPreset(v); err != nil {
				out = append(out, badValueFinding(abbrev, ins.HostPos(idx, "sandbox", "preset"),
					fmt.Sprintf(`host %q sandbox.preset must be "locked", "balanced" or "open", not %q`, label, v),
					suggestFromStrings(v, []string{"locked", "balanced", "open"})))
			}
		}
		if v := h.Sandbox.CPMax; v != "" {
			if _, _, err := api.ParseCPMax(v); err != nil {
				out = append(out, badValueFinding(abbrev, ins.HostPos(idx, "sandbox", "cp_max"),
					fmt.Sprintf("host %q sandbox.cp_max: %s", label, err.Error()), nil))
			}
		}
	}
	if h.Network != nil {
		out = append(out, validateHostNetworkRules(abbrev, idx, label, "network", h.Network, ins)...)
	}
	if h.Classifier != nil {
		out = append(out, validateHostClassifier(abbrev, idx, label, h.Classifier, ins)...)
	}
	if h.Lock != nil {
		out = append(out, validateHostLockSection(abbrev, idx, label, h.Lock, ins)...)
	}
	return out
}

func validateHostLockSection(abbrev string, idx int, label string, lk *client.LockSettings, ins *client.TOMLInspection) []configFinding {
	var out []configFinding
	for _, d := range lk.Deny {
		if _, err := grant.CheckHost(d, true, true); err != nil {
			out = append(out, badValueFinding(abbrev, ins.HostPos(idx, "lock", "deny"),
				fmt.Sprintf("host %q lock.deny: %s", label, err.Error()), nil))
		}
	}
	if lk.Sandbox != nil {
		if client.HasHostRuleValue(lk.Sandbox.Host) {
			out = append(out, hostRuleLayerFinding(abbrev, ins.HostPos(idx, "lock", "sandbox", "host"),
				fmt.Sprintf("host %q lock.sandbox.host cannot go in [host.lock], because the invoker always picks the host", label)))
		}
		if v := lk.Sandbox.Wall; v != "" && v != "none" && v != "process" && v != "gvisor" && v != "microvm" {
			out = append(out, badValueFinding(abbrev, ins.HostPos(idx, "lock", "sandbox", "wall"),
				fmt.Sprintf(`host %q lock.sandbox.wall must be "none", "process", "gvisor" or "microvm", not %q`, label, v),
				suggestFromStrings(v, []string{"none", "process", "gvisor", "microvm"})))
		}
		if v := lk.Sandbox.Preset; v != "" {
			if _, err := api.ParseSandboxPreset(v); err != nil {
				out = append(out, badValueFinding(abbrev, ins.HostPos(idx, "lock", "sandbox", "preset"),
					fmt.Sprintf(`host %q lock.sandbox.preset must be "locked", "balanced" or "open", not %q`, label, v),
					suggestFromStrings(v, []string{"locked", "balanced", "open"})))
			}
		}
		if lk.Sandbox.Checkpoints != nil {
			if err := api.CheckCheckpoints(*lk.Sandbox.Checkpoints); err != nil {
				out = append(out, badValueFinding(abbrev, ins.HostPos(idx, "lock", "sandbox", "checkpoints"),
					fmt.Sprintf("host %q lock.sandbox.checkpoints: %s", label, err.Error()), nil))
			}
		}
	}
	if lk.Network != nil {
		if v := lk.Network.Unknown; v != "" && v != "deny" && v != "ask" && v != "allow" && v != "classify" {
			out = append(out, badValueFinding(abbrev, ins.HostPos(idx, "lock", "network", "unknown"),
				fmt.Sprintf(`host %q lock.network.unknown must be "deny", "ask", "allow" or "classify", not %q`, label, v),
				suggestFromStrings(v, []string{"deny", "ask", "allow", "classify"})))
		}
		for _, d := range lk.Network.Deny {
			if _, err := grant.CheckHost(d, true, true); err != nil {
				out = append(out, badValueFinding(abbrev, ins.HostPos(idx, "lock", "network", "deny"),
					fmt.Sprintf("host %q lock.network.deny: %s", label, err.Error()), nil))
			}
		}
		var mb int64
		if lk.Network.ModelBudget != nil {
			mb = *lk.Network.ModelBudget
		}
		out = append(out, validateNetworkBudgetsAndAge(abbrev, lk.Network.MinReleaseAge, mb, lk.Network.UploadBudget, func(key string) client.ConfigPos {
			return ins.HostPos(idx, "lock", "network", key)
		})...)
	}
	return out
}

func validateHostNetworkRules(abbrev string, idx int, label, tbl string, nw *client.PolicyNetwork, ins *client.TOMLInspection) []configFinding {
	var out []configFinding
	if v := nw.Unknown; v != "" && v != "deny" && v != "ask" && v != "allow" && v != "classify" {
		out = append(out, badValueFinding(abbrev, ins.HostPos(idx, tbl, "unknown"),
			fmt.Sprintf(`host %q %s.unknown must be "deny", "ask", "allow" or "classify", not %q`, label, tbl, v),
			suggestFromStrings(v, []string{"deny", "ask", "allow", "classify"})))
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

func validateHostClassifier(abbrev string, idx int, label string, cl *client.ClassifierSettings, ins *client.TOMLInspection) []configFinding {
	var out []configFinding
	if v := cl.Judge; v != "" && v != "none" && v != "model" && v != "command" {
		out = append(out, badValueFinding(abbrev, ins.HostPos(idx, "classifier", "judge"),
			fmt.Sprintf(`host %q classifier.judge must be "none", "model" or "command", not %q`, label, v),
			suggestFromStrings(v, []string{"none", "model", "command"})))
	}
	if v := cl.Unsure; v != "" && v != "ask" && v != "deny" {
		out = append(out, badValueFinding(abbrev, ins.HostPos(idx, "classifier", "unsure"),
			fmt.Sprintf(`host %q classifier.unsure must be "ask" or "deny", not %q`, label, v),
			suggestFromStrings(v, []string{"ask", "deny"})))
	}
	if v := cl.MaxScope; v != "" && v != "once" && v != "session" {
		out = append(out, badValueFinding(abbrev, ins.HostPos(idx, "classifier", "max_scope"),
			fmt.Sprintf(`host %q classifier.max_scope must be "once" or "session", not %q`, label, v),
			suggestFromStrings(v, []string{"once", "session"})))
	}
	return out
}

func validateClassifierLayerValues(abbrev, label string, cl *client.ClassifierSettings, ins *client.TOMLInspection, path []string) []configFinding {
	var out []configFinding
	posOf := func(k string) client.ConfigPos {
		p := append(append([]string(nil), path...), k)
		return ins.Pos(p...)
	}
	if v := cl.Judge; v != "" && v != "none" && v != "model" && v != "command" {
		out = append(out, badValueFinding(abbrev, posOf("judge"),
			fmt.Sprintf(`%s.judge must be "none", "model" or "command", not %q`, label, v),
			suggestFromStrings(v, []string{"none", "model", "command"})))
	}
	if v := cl.Unsure; v != "" && v != "ask" && v != "deny" {
		out = append(out, badValueFinding(abbrev, posOf("unsure"),
			fmt.Sprintf(`%s.unsure must be "ask" or "deny", not %q`, label, v),
			suggestFromStrings(v, []string{"ask", "deny"})))
	}
	if v := cl.MaxScope; v != "" && v != "once" && v != "session" {
		out = append(out, badValueFinding(abbrev, posOf("max_scope"),
			fmt.Sprintf(`%s.max_scope must be "once" or "session", not %q`, label, v),
			suggestFromStrings(v, []string{"once", "session"})))
	}
	return out
}

func validateLockSection(abbrev, label string, lk *client.LockSettings, ins *client.TOMLInspection, path []string) []configFinding {
	var out []configFinding
	posOf := func(parts ...string) client.ConfigPos {
		p := append(append([]string(nil), path...), parts...)
		return ins.Pos(p...)
	}
	for _, d := range lk.Deny {
		if _, err := grant.CheckHost(d, true, true); err != nil {
			out = append(out, badValueFinding(abbrev, posOf("deny"), label+".deny: "+err.Error(), nil))
		}
	}
	if lk.Sandbox != nil {
		out = append(out, validateLockSandboxSection(abbrev, label, lk.Sandbox, posOf)...)
	}
	if lk.Network != nil {
		if v := lk.Network.Unknown; v != "" && v != "deny" && v != "ask" && v != "allow" && v != "classify" {
			out = append(out, badValueFinding(abbrev, posOf("network", "unknown"),
				fmt.Sprintf(`%s.network.unknown must be "deny", "ask", "allow" or "classify", not %q`, label, v),
				suggestFromStrings(v, []string{"deny", "ask", "allow", "classify"})))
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
		out = append(out, validateClassifierLayerValues(abbrev, label+".classifier", lk.Classifier, ins, append(append([]string(nil), path...), "classifier"))...)
	}
	return out
}

func validateLockSandboxSection(abbrev, label string, sb *client.LockSandboxSettings, posOf func(...string) client.ConfigPos) []configFinding {
	var out []configFinding
	if client.HasHostRuleValue(sb.Host) {
		out = append(out, hostRuleLayerFinding(abbrev, posOf("sandbox", "host"),
			"sandbox.host cannot go in [lock], because the invoker always picks the host"))
	}
	if v := sb.Wall; v != "" && v != "none" && v != "process" && v != "gvisor" && v != "microvm" {
		out = append(out, badValueFinding(abbrev, posOf("sandbox", "wall"),
			fmt.Sprintf(`%s.sandbox.wall must be "none", "process", "gvisor" or "microvm", not %q`, label, v),
			suggestFromStrings(v, []string{"none", "process", "gvisor", "microvm"})))
	}
	if v := sb.Preset; v != "" {
		if _, err := api.ParseSandboxPreset(v); err != nil {
			out = append(out, badValueFinding(abbrev, posOf("sandbox", "preset"),
				fmt.Sprintf(`%s.sandbox.preset must be "locked", "balanced" or "open", not %q`, label, v),
				suggestFromStrings(v, []string{"locked", "balanced", "open"})))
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

func layerKeyFinding(abbrev string, pos client.ConfigPos, msg string) configFinding {
	return configFinding{
		Path:     abbrev,
		Line:     pos.Line,
		Column:   pos.Column,
		Severity: "error",
		Code:     "layer_key",
		Message:  msg,
	}
}

func badValueFinding(abbrev string, pos client.ConfigPos, msg string, sugg []string) configFinding {
	return configFinding{
		Path:        abbrev,
		Line:        pos.Line,
		Column:      pos.Column,
		Severity:    "error",
		Code:        "bad_value",
		Message:     msg,
		Suggestions: sugg,
	}
}

// currentDirConfigLayers returns the policy layers that apply to the current
// working folder for `config check` (cli-spec 13.5).
func currentDirConfigLayers() []string {
	s, err := client.LoadSettingsRawStrict()
	if err != nil {
		return []string{}
	}
	layers := []string{"built-in", "all"}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	origin, _ := client.RepoOrigin(ctx, ".")
	cancel()
	activeProfile := s.Sandbox.Profile
	if origin != "" {
		for _, pat := range client.MatchRepoSections(origin, s.Repos) {
			layers = append(layers, "repo:"+pat)
			if rc := s.Repos[pat]; rc.Sandbox.Profile != "" {
				activeProfile = rc.Sandbox.Profile
			}
		}
	}
	if activeProfile != "" {
		layers = append(layers, "profile:"+activeProfile)
	}
	return layers
}
