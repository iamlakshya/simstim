package cli

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
)

func validatePackageSettings(abbrev string, s client.Settings, ins *client.TOMLInspection) []configFinding {
	var out []configFinding
	if v := s.Sandbox.Preset; v != "" {
		if _, err := api.ParseSandboxPreset(v); err != nil {
			pos := ins.Pos("sandbox", "preset")
			out = append(out, configFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "sandbox_preset_invalid",
				Message:     strings.TrimSuffix(api.SandboxPresetMessage(v), "."),
				Suggestions: suggestFromStrings(v, []string{"locked", "balanced", "open"}),
			})
		}
	}
	if v := s.Sandbox.PackageManagers; v != "" {
		if _, err := api.ParsePackageManagers(v); err != nil {
			pos := ins.Pos("sandbox", "package_managers")
			out = append(out, configFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "package_level_invalid",
				Message:     strings.TrimSuffix(api.PackageLevelMessage(v), "."),
				Suggestions: suggestFromStrings(v, []string{api.PackageLevelGuarded, api.PackageLevelStrict, api.PackageLevelOff}),
			})
		}
	}
	if v := s.Sandbox.System; v != "" {
		if _, err := api.ParseSandboxSystem(v); err != nil {
			pos := ins.Pos("sandbox", "system")
			out = append(out, configFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "system_invalid",
				Message:     strings.TrimSuffix(api.SandboxSystemMessage(v), "."),
				Suggestions: suggestFromStrings(v, []string{api.SandboxSystemReset, api.SandboxSystemKeep}),
			})
		}
	}
	out = append(out, validateSandboxLimits(abbrev, s, ins)...)
	out = append(out, validateNetworkPolicySettings(abbrev, s, ins)...)
	out = append(out, validateNetworkBudgetsAndAge(abbrev, s.Network.MinReleaseAge, s.Network.ModelBudget, s.Network.UploadBudget, func(key string) client.ConfigPos {
		return ins.Pos("network", key)
	})...)
	if v := s.Images.Fetch; v != "" {
		if _, err := api.ParseImagesFetch(v); err != nil {
			pos := ins.Pos("images", "fetch")
			out = append(out, configFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "bad_value",
				Message:     fmt.Sprintf(`images.fetch must be "auto", "host" or "laptop", not %q`, v),
				Suggestions: suggestFromStrings(v, []string{api.ImagesFetchAuto, api.ImagesFetchHost, api.ImagesFetchLaptop}),
			})
		}
	}
	if v := s.Sandbox.Shell; v != "" {
		if strings.TrimSpace(v) == "" || strings.ContainsAny(v, "\x00\r\n") {
			pos := ins.Pos("sandbox", "shell")
			out = append(out, configFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "bad_value",
				Message:  "sandbox.shell must be a shell path or command name without control characters",
			})
		}
	}
	for _, rel := range s.Sandbox.Keep {
		if _, err := api.CheckKeepPath(rel); err != nil {
			pos := ins.Pos("sandbox", "keep")
			out = append(out, configFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     api.KeepRefusedCode,
				Message:  err.Error(),
			})
		}
	}
	return out
}

func validateNetworkList(abbrev string, list []string, isDeny bool, pos client.ConfigPos) []configFinding {
	var out []configFinding
	for _, raw := range list {
		if _, err := grant.CheckTarget(raw, grant.CheckOptions{AllowIDN: true, IsDeny: isDeny}); err != nil {
			code := "bad_value"
			var ce *grant.CheckError
			if errors.As(err, &ce) && ce.Code != "" {
				code = ce.Code
			}
			out = append(out, configFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     code,
				Message:  strings.TrimSuffix(err.Error(), "."),
			})
		}
	}
	return out
}

func validatePolicyLayers(abbrev, section string, layers map[string]client.PolicyLayer, baseUnknown string, baseCls api.ClassifierConfig, ins *client.TOMLInspection) []configFinding {
	if len(layers) == 0 {
		return nil
	}
	names := make([]string, 0, len(layers))
	for k := range layers {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []configFinding
	for _, name := range names {
		l := layers[name]
		if v := l.Sandbox.Preset; v != "" {
			if _, err := api.ParseSandboxPreset(v); err != nil {
				pos := ins.Pos(section, name, "sandbox", "preset")
				out = append(out, configFinding{
					Path:        abbrev,
					Line:        pos.Line,
					Column:      pos.Column,
					Severity:    "error",
					Code:        "sandbox_preset_invalid",
					Message:     strings.TrimSuffix(api.SandboxPresetMessage(v), "."),
					Suggestions: suggestFromStrings(v, []string{"locked", "balanced", "open"}),
				})
			}
		}
		if v := l.Network.Unknown; v != "" {
			if _, err := api.ParseNetworkUnknown(v); err != nil {
				pos := ins.Pos(section, name, "network", "unknown")
				out = append(out, configFinding{
					Path:        abbrev,
					Line:        pos.Line,
					Column:      pos.Column,
					Severity:    "error",
					Code:        "network_unknown_invalid",
					Message:     strings.TrimSuffix(api.NetworkUnknownMessage(v), "."),
					Suggestions: suggestFromStrings(v, []string{"ask", "deny", "allow", "classify"}),
				})
			}
		}
		if v := l.Network.Hold; v != "" {
			if _, _, err := api.ParseNetworkHold(v); err != nil {
				pos := ins.Pos(section, name, "network", "hold")
				out = append(out, configFinding{
					Path:     abbrev,
					Line:     pos.Line,
					Column:   pos.Column,
					Severity: "error",
					Code:     "network_hold_invalid",
					Message:  strings.TrimSuffix(api.NetworkHoldMessage(v), "."),
				})
			}
		}
		if v := l.Network.AskOpen; v != "" {
			if _, _, err := api.ParseNetworkAskOpen(v); err != nil {
				pos := ins.Pos(section, name, "network", "ask_open")
				out = append(out, configFinding{
					Path:     abbrev,
					Line:     pos.Line,
					Column:   pos.Column,
					Severity: "error",
					Code:     "network_ask_open_invalid",
					Message:  strings.TrimSuffix(api.NetworkAskOpenMessage(v), "."),
				})
			}
		}
		out = append(out, validateNetworkBudgetsAndAge(abbrev, l.Network.MinReleaseAge, l.Network.ModelBudget, l.Network.UploadBudget, func(key string) client.ConfigPos {
			return ins.Pos(section, name, "network", key)
		})...)
		out = append(out, validateNetworkList(abbrev, l.Network.Allow, false, ins.Pos(section, name, "network", "allow"))...)
		out = append(out, validateNetworkList(abbrev, l.Network.Deny, true, ins.Pos(section, name, "network", "deny"))...)
		out = append(out, validatePushList(abbrev, l.Network.Push, ins.Pos(section, name, "network", "push"))...)
		out = append(out, validateModelTools(abbrev, l.Network.ModelTools, func(host string) client.ConfigPos {
			return ins.Pos(section, name, "network", "model_tools", host)
		})...)
		effUnknown := l.Network.Unknown
		if effUnknown == "" {
			effUnknown = baseUnknown
		}
		out = append(out, validateClassifierSettings(abbrev, baseCls, client.ClassifierSettingsToAPI(l.Classifier), effUnknown, func(key string) client.ConfigPos {
			return ins.Pos(section, name, "classifier", key)
		})...)
	}
	return out
}

func validateNetworkBudgetsAndAge(abbrev, minAge string, modelBudget int64, uploadBudget string, posFor func(string) client.ConfigPos) []configFinding {
	var out []configFinding
	if minAge != "" {
		if _, _, err := api.ParseMinReleaseAge(minAge); err != nil {
			pos := posFor("min_release_age")
			out = append(out, configFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "release_age_invalid",
				Message:  strings.TrimSuffix(api.ReleaseAgeMessage(minAge), "."),
			})
		}
	}
	if modelBudget < 0 {
		pos := posFor("model_budget")
		out = append(out, configFinding{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "model_budget_invalid",
			Message:  strings.TrimSuffix(api.ModelBudgetMessage(modelBudget), "."),
		})
	}
	if uploadBudget != "" {
		if _, _, err := api.ParseUploadBudget(uploadBudget); err != nil {
			pos := posFor("upload_budget")
			out = append(out, configFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "upload_budget_invalid",
				Message:  strings.TrimSuffix(api.UploadBudgetMessage(uploadBudget), "."),
			})
		}
	}
	return out
}

func validatePushList(abbrev string, list []string, pos client.ConfigPos) []configFinding {
	var out []configFinding
	for _, raw := range list {
		if _, _, _, err := api.NormalizePushRepo(raw); err != nil {
			msg := strings.TrimSuffix(err.Error(), ".")
			if before, _, ok := strings.Cut(msg, ". Try: "); ok {
				msg = before
			}
			out = append(out, configFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "network_push_invalid",
				Message:  msg,
			})
		}
	}
	return out
}

func validateModelTools(abbrev string, m map[string][]string, posFor func(host string) client.ConfigPos) []configFinding {
	if len(m) == 0 {
		return nil
	}
	hosts := make([]string, 0, len(m))
	for h := range m {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	known := api.ModelToolGrantNames()
	var out []configFinding
	for _, host := range hosts {
		pos := posFor(host)
		if _, err := api.NormalizeModelToolHost(host); err != nil {
			msg := strings.TrimSuffix(err.Error(), ".")
			if before, _, ok := strings.Cut(msg, ". Try: "); ok {
				msg = before
			}
			out = append(out, configFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "model_tools_invalid",
				Message:  msg,
			})
			continue
		}
		for _, tool := range m[host] {
			name := strings.TrimSpace(tool)
			if !api.ValidModelToolGrant(name) {
				out = append(out, configFinding{
					Path:        abbrev,
					Line:        pos.Line,
					Column:      pos.Column,
					Severity:    "error",
					Code:        "model_tools_invalid",
					Message:     fmt.Sprintf("unknown model tool grant %q in network.model_tools for %q", tool, host),
					Suggestions: suggestFromStrings(name, known),
				})
			}
		}
	}
	return out
}

func validateSandboxLimits(abbrev string, s client.Settings, ins *client.TOMLInspection) []configFinding {
	var out []configFinding
	if v := s.Sandbox.PullMax; v != "" {
		if _, _, err := api.ParsePullMax(v); err != nil {
			pos := ins.Pos("sandbox", "pull_max")
			out = append(out, configFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "pull_max_invalid",
				Message:  strings.TrimSuffix(api.PullMaxMessage(v), "."),
			})
		}
	}
	if v := s.Sandbox.CPMax; v != "" {
		if _, _, err := api.ParseCPMax(v); err != nil {
			pos := ins.Pos("sandbox", "cp_max")
			out = append(out, configFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "cp_max_invalid",
				Message:  strings.TrimSuffix(api.CPMaxMessage(v), "."),
			})
		}
	}
	return out
}

func validateNetworkPolicySettings(abbrev string, s client.Settings, ins *client.TOMLInspection) []configFinding {
	var out []configFinding
	if v := s.Network.Unknown; v != "" {
		if _, err := api.ParseNetworkUnknown(v); err != nil {
			pos := ins.Pos("network", "unknown")
			out = append(out, configFinding{
				Path:        abbrev,
				Line:        pos.Line,
				Column:      pos.Column,
				Severity:    "error",
				Code:        "network_unknown_invalid",
				Message:     strings.TrimSuffix(api.NetworkUnknownMessage(v), "."),
				Suggestions: suggestFromStrings(v, []string{"ask", "deny", "allow", "classify"}),
			})
		}
	}
	if v := s.Network.Hold; v != "" {
		if _, _, err := api.ParseNetworkHold(v); err != nil {
			pos := ins.Pos("network", "hold")
			out = append(out, configFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "network_hold_invalid",
				Message:  strings.TrimSuffix(api.NetworkHoldMessage(v), "."),
			})
		}
	}
	if v := s.Network.AskOpen; v != "" {
		if _, _, err := api.ParseNetworkAskOpen(v); err != nil {
			pos := ins.Pos("network", "ask_open")
			out = append(out, configFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "network_ask_open_invalid",
				Message:  strings.TrimSuffix(api.NetworkAskOpenMessage(v), "."),
			})
		}
	}
	out = append(out, validateNetworkList(abbrev, s.Network.Allow, false, ins.Pos("network", "allow"))...)
	out = append(out, validateNetworkList(abbrev, s.Network.Deny, true, ins.Pos("network", "deny"))...)
	out = append(out, validatePushList(abbrev, s.Network.Push, ins.Pos("network", "push"))...)
	out = append(out, validateModelTools(abbrev, s.Network.ModelTools, func(host string) client.ConfigPos {
		return ins.Pos("network", "model_tools", host)
	})...)
	baseCls := client.SettingsClassifier(s)
	out = append(out, validateClassifierSettings(abbrev, api.ClassifierConfig{}, baseCls, s.Network.Unknown, func(key string) client.ConfigPos {
		return ins.Pos("classifier", key)
	})...)
	out = append(out, validatePolicyLayers(abbrev, "profiles", s.Profiles, s.Network.Unknown, baseCls, ins)...)
	out = append(out, validatePolicyLayers(abbrev, "repos", s.Repos, s.Network.Unknown, baseCls, ins)...)
	return out
}
