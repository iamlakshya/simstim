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
	out = append(out, validateNetworkPolicySettings(abbrev, s, ins)...)
	if v := s.Network.MinReleaseAge; v != "" {
		if _, _, err := api.ParseMinReleaseAge(v); err != nil {
			pos := ins.Pos("network", "min_release_age")
			out = append(out, configFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "release_age_invalid",
				Message:  strings.TrimSuffix(api.ReleaseAgeMessage(v), "."),
			})
		}
	}
	if s.Network.ModelBudget < 0 {
		pos := ins.Pos("network", "model_budget")
		out = append(out, configFinding{
			Path:     abbrev,
			Line:     pos.Line,
			Column:   pos.Column,
			Severity: "error",
			Code:     "model_budget_invalid",
			Message:  strings.TrimSuffix(api.ModelBudgetMessage(s.Network.ModelBudget), "."),
		})
	}
	if v := s.Network.UploadBudget; v != "" {
		if _, _, err := api.ParseUploadBudget(v); err != nil {
			pos := ins.Pos("network", "upload_budget")
			out = append(out, configFinding{
				Path:     abbrev,
				Line:     pos.Line,
				Column:   pos.Column,
				Severity: "error",
				Code:     "upload_budget_invalid",
				Message:  strings.TrimSuffix(api.UploadBudgetMessage(v), "."),
			})
		}
	}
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

func validatePolicyLayers(abbrev, section string, layers map[string]client.PolicyLayer, ins *client.TOMLInspection) []configFinding {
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
					Suggestions: suggestFromStrings(v, []string{"ask", "deny", "allow"}),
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
		out = append(out, validateNetworkList(abbrev, l.Network.Allow, false, ins.Pos(section, name, "network", "allow"))...)
		out = append(out, validateNetworkList(abbrev, l.Network.Deny, true, ins.Pos(section, name, "network", "deny"))...)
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
				Suggestions: suggestFromStrings(v, []string{"ask", "deny", "allow"}),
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
	out = append(out, validatePolicyLayers(abbrev, "profiles", s.Profiles, ins)...)
	out = append(out, validatePolicyLayers(abbrev, "repos", s.Repos, ins)...)
	return out
}
