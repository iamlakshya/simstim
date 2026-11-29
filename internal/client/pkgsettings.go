package client

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

// CheckPackageManagers validates sandbox.package_managers and returns a
// UserError with code "package_level_invalid" when invalid (spec 7.10).
func CheckPackageManagers(raw string) (string, error) {
	lvl, err := api.ParsePackageManagers(raw)
	if err != nil {
		return "", &UserError{
			Msg:  api.PackageLevelMessage(raw),
			Hint: api.PackageLevelHint,
			Code: "package_level_invalid",
			Kind: KindUsage,
		}
	}
	return lvl, nil
}

// CheckMinReleaseAge validates network.min_release_age and returns a
// UserError with code "release_age_invalid" when invalid (spec 7.10).
func CheckMinReleaseAge(raw string) (days int, canonical string, err error) {
	days, canonical, err = api.ParseMinReleaseAge(raw)
	if err != nil {
		return 0, "", &UserError{
			Msg:  api.ReleaseAgeMessage(raw),
			Hint: api.ReleaseAgeHint,
			Code: "release_age_invalid",
			Kind: KindUsage,
		}
	}
	return days, canonical, nil
}

// CheckModelBudget validates network.model_budget and returns a UserError with
// code "model_budget_invalid" when invalid (spec 17.8).
func CheckModelBudget(tokens int64) error {
	if err := api.CheckModelBudget(tokens); err != nil {
		return &UserError{
			Msg:  api.ModelBudgetMessage(tokens),
			Hint: api.ModelBudgetHint,
			Code: "model_budget_invalid",
			Kind: KindUsage,
		}
	}
	return nil
}

// CheckUploadBudget validates network.upload_budget and returns a UserError
// with code "upload_budget_invalid" when invalid (spec 7.2).
func CheckUploadBudget(raw string) (bytes int64, canonical string, err error) {
	bytes, canonical, err = api.ParseUploadBudget(raw)
	if err != nil {
		return 0, "", &UserError{
			Msg:  api.UploadBudgetMessage(raw),
			Hint: api.UploadBudgetHint,
			Code: "upload_budget_invalid",
			Kind: KindUsage,
		}
	}
	return bytes, canonical, nil
}

// CheckSandboxSystem validates sandbox.system and returns a UserError with code
// "system_invalid" when invalid (spec 6.6, 9.1).
func CheckSandboxSystem(raw string) (string, error) {
	sys, err := api.ParseSandboxSystem(raw)
	if err != nil {
		return "", &UserError{
			Msg:  api.SandboxSystemMessage(raw),
			Hint: api.SandboxSystemHint,
			Code: "system_invalid",
			Kind: KindUsage,
		}
	}
	return sys, nil
}

// CheckPullMax validates sandbox.pull_max and returns a UserError with code
// "pull_max_invalid" when invalid (spec 6.10 and 8.1).
func CheckPullMax(raw string) (bytes int64, canonical string, err error) {
	bytes, canonical, err = api.ParsePullMax(raw)
	if err != nil {
		return 0, "", &UserError{
			Msg:  api.PullMaxMessage(raw),
			Hint: api.PullMaxHint,
			Code: "pull_max_invalid",
			Kind: KindUsage,
		}
	}
	return bytes, canonical, nil
}

// CheckSandboxPreset validates sandbox.preset and returns a UserError when invalid.
func CheckSandboxPreset(raw string) (string, error) {
	p, err := api.ParseSandboxPreset(raw)
	if err != nil {
		return "", &UserError{
			Msg:  api.SandboxPresetMessage(raw),
			Hint: api.SandboxPresetHint,
			Code: "sandbox_preset_invalid",
			Kind: KindUsage,
		}
	}
	return p, nil
}

// CheckNetworkUnknown validates network.unknown and returns a UserError when invalid.
func CheckNetworkUnknown(raw string) (string, error) {
	u, err := api.ParseNetworkUnknown(raw)
	if err != nil {
		return "", &UserError{
			Msg:  api.NetworkUnknownMessage(raw),
			Hint: api.NetworkUnknownHint,
			Code: "network_unknown_invalid",
			Kind: KindUsage,
		}
	}
	return u, nil
}

// CheckNetworkHold validates network.hold and returns a UserError when invalid.
func CheckNetworkHold(raw string) (string, error) {
	_, canon, err := api.ParseNetworkHold(raw)
	if err != nil {
		return "", &UserError{
			Msg:  api.NetworkHoldMessage(raw),
			Hint: api.NetworkHoldHint,
			Code: "network_hold_invalid",
			Kind: KindUsage,
		}
	}
	return canon, nil
}

// CheckNetworkAskOpen validates network.ask_open and returns a UserError when invalid.
func CheckNetworkAskOpen(raw string) (string, error) {
	_, canon, err := api.ParseNetworkAskOpen(raw)
	if err != nil {
		return "", &UserError{
			Msg:  api.NetworkAskOpenMessage(raw),
			Hint: api.NetworkAskOpenHint,
			Code: "network_ask_open_invalid",
			Kind: KindUsage,
		}
	}
	return canon, nil
}

// ValidatePackageSettings checks sandbox and network policy defaults in s,
// returning a UserError on invalid values.
func ValidatePackageSettings(s Settings) error {
	if _, err := CheckSandboxPreset(s.Sandbox.Preset); err != nil {
		return err
	}
	if _, err := CheckPackageManagers(s.Sandbox.PackageManagers); err != nil {
		return err
	}
	if _, err := CheckSandboxSystem(s.Sandbox.System); err != nil {
		return err
	}
	if _, _, err := CheckPullMax(s.Sandbox.PullMax); err != nil {
		return err
	}
	if _, _, err := CheckCPMax(s.Sandbox.CPMax); err != nil {
		return err
	}
	if _, err := CheckNetworkUnknown(s.Network.Unknown); err != nil {
		return err
	}
	if _, err := CheckNetworkHold(s.Network.Hold); err != nil {
		return err
	}
	if _, err := CheckNetworkAskOpen(s.Network.AskOpen); err != nil {
		return err
	}
	if _, _, err := CheckMinReleaseAge(s.Network.MinReleaseAge); err != nil {
		return err
	}
	if err := CheckModelBudget(s.Network.ModelBudget); err != nil {
		return err
	}
	if _, _, err := CheckUploadBudget(s.Network.UploadBudget); err != nil {
		return err
	}
	return nil
}

// CheckSandboxKeep validates every [sandbox] keep entry and returns normalized
// paths, or a KindRefused UserError with code "keep_refused" (spec 6.11).
func CheckSandboxKeep(keep []string) ([]string, error) {
	if len(keep) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(keep))
	for _, raw := range keep {
		clean, err := api.CheckKeepPath(raw)
		if err != nil {
			return nil, &UserError{
				Msg:  err.Error(),
				Hint: "Remove shell startup and hook files (such as .bashrc or .profile) from [sandbox] keep in config.toml.",
				Code: api.KeepRefusedCode,
				Kind: KindRefused,
			}
		}
		if !slices.Contains(out, clean) {
			out = append(out, clean)
		}
	}
	return out, nil
}

// withPackageSettings fills and validates a session's package manager, microvm
// defaults, network budget and sandbox keep/shell defaults from config.toml
// when the session is walled or explicitly specifies them.
func withPackageSettings(a NewArgs) (NewArgs, error) {
	walled := a.Wall != "" && a.Wall != "none"
	s := LoadSettings()
	if len(a.Keep) == 0 && walled && len(s.Sandbox.Keep) > 0 {
		a.Keep = slices.Clone(s.Sandbox.Keep)
	}
	if len(a.Keep) > 0 {
		keep, err := CheckSandboxKeep(a.Keep)
		if err != nil {
			return a, err
		}
		a.Keep = keep
	}
	if a.Shell == "" && (walled || a.In != "") && s.Sandbox.Shell != "" {
		a.Shell = s.Sandbox.Shell
	}
	if !walled && !hasWalledSettingsOverride(a) {
		return a, nil
	}
	var err error
	a, err = applyPolicyLayers(a, s)
	if err != nil {
		return a, err
	}

	if a.PackageManagers == "" {
		a.PackageManagers = s.Sandbox.PackageManagers
	}
	lvl, err := CheckPackageManagers(a.PackageManagers)
	if err != nil {
		return a, err
	}
	a.PackageManagers = lvl

	sys, err := CheckSandboxSystem(s.Sandbox.System)
	if err != nil {
		return a, err
	}
	if !a.KeepSystem && sys == api.SandboxSystemKeep && a.Wall == "microvm" {
		a.KeepSystem = true
	}
	if a.Image == "" && s.Sandbox.Image != "" && walled && a.Wall != "plain" {
		a.Image = s.Sandbox.Image
	}
	if !a.Sudo && s.Sandbox.Sudo && walled {
		a.Sudo = true
	}
	if !a.Docker && s.Sandbox.Docker && walled {
		a.Docker = true
	}

	if a.MinReleaseAge == "" {
		a.MinReleaseAge = s.Network.MinReleaseAge
	}
	_, age, err := CheckMinReleaseAge(a.MinReleaseAge)
	if err != nil {
		return a, err
	}
	a.MinReleaseAge = age

	if a.ModelBudget == 0 {
		a.ModelBudget = s.Network.ModelBudget
	}
	if err := CheckModelBudget(a.ModelBudget); err != nil {
		return a, err
	}

	if a.UploadBudget == "" {
		a.UploadBudget = s.Network.UploadBudget
	}
	_, upBudget, err := CheckUploadBudget(a.UploadBudget)
	if err != nil {
		return a, err
	}
	a.UploadBudget = upBudget

	if len(s.Sandbox.Env) > 0 {
		merged := maps.Clone(s.Sandbox.Env)
		maps.Copy(merged, a.SandboxEnv)
		a.SandboxEnv = merged
	}
	return a, nil
}

func hasWalledSettingsOverride(a NewArgs) bool {
	return a.PackageManagers != "" || a.MinReleaseAge != "" ||
		a.ModelBudget != 0 || a.UploadBudget != "" || len(a.SandboxEnv) > 0 ||
		a.Image != "" || a.KeepSystem || a.Docker || a.Sudo ||
		a.Preset != "" || a.Profile != "" || a.Repo != "" || a.NetworkLAN != nil || a.NetworkUnknown != "" ||
		a.NetworkHold != "" || a.NetworkAskOpen != "" ||
		len(a.NetworkAllow) > 0 || len(a.NetworkDeny) > 0 ||
		len(a.NetworkPush) > 0 || len(a.NetworkModelTools) > 0
}

type resolvedPolicy struct {
	preset, profile, unknown, hold, askOpen string
	lan                                     *bool
	allow, deny, push                       []string
	modelTools                              map[string][]string
}

func (p *resolvedPolicy) merge(l PolicyLayer) {
	if l.Sandbox.Preset != "" {
		p.preset = l.Sandbox.Preset
	}
	if l.Sandbox.Profile != "" {
		p.profile = l.Sandbox.Profile
	}
	if l.Network.LAN != nil {
		p.lan = l.Network.LAN
	}
	if l.Network.Unknown != "" {
		p.unknown = l.Network.Unknown
	}
	if l.Network.Hold != "" {
		p.hold = l.Network.Hold
	}
	if l.Network.AskOpen != "" {
		p.askOpen = l.Network.AskOpen
	}
	p.allow = append(p.allow, l.Network.Allow...)
	p.deny = append(p.deny, l.Network.Deny...)
	p.push = append(p.push, l.Network.Push...)
	p.modelTools = mergeModelToolsMap(p.modelTools, l.Network.ModelTools)
}

func mergeModelToolsMap(base, extra map[string][]string) map[string][]string {
	if len(extra) == 0 {
		return base
	}
	out := make(map[string][]string, len(base)+len(extra))
	for k, vals := range base {
		out[k] = slices.Clone(vals)
	}
	for k, vals := range extra {
		cur := out[k]
		for _, v := range vals {
			if !slices.Contains(cur, v) {
				cur = append(cur, v)
			}
		}
		out[k] = cur
	}
	return out
}

// applyPolicyLayers resolves policy layers in spec 8.2 order:
// all sessions -> repo -> profile -> session flags.
func applyPolicyLayers(a NewArgs, s Settings) (NewArgs, error) {
	p := resolvedPolicy{
		preset:     s.Sandbox.Preset,
		profile:    s.Sandbox.Profile,
		lan:        s.Network.LAN,
		unknown:    s.Network.Unknown,
		hold:       s.Network.Hold,
		askOpen:    s.Network.AskOpen,
		allow:      slices.Clone(s.Network.Allow),
		deny:       slices.Clone(s.Network.Deny),
		push:       slices.Clone(s.Network.Push),
		modelTools: mergeModelToolsMap(nil, s.Network.ModelTools),
	}
	if a.Repo != "" {
		for _, pat := range MatchRepoSections(a.Repo, s.Repos) {
			p.merge(s.Repos[pat])
		}
	}
	if a.Profile != "" {
		p.profile = a.Profile
	}
	if pl, ok := s.Profiles[p.profile]; p.profile != "" && ok {
		p.merge(pl)
	}
	a.Profile = p.profile
	a.NetworkAllow = append(p.allow, a.NetworkAllow...)
	a.NetworkDeny = append(p.deny, a.NetworkDeny...)
	a.NetworkPush = append(p.push, a.NetworkPush...)
	a.NetworkModelTools = mergeModelToolsMap(p.modelTools, a.NetworkModelTools)
	return checkResolvedPolicyArgs(a, p)
}

func checkResolvedPolicyArgs(a NewArgs, p resolvedPolicy) (NewArgs, error) {
	if a.Preset == "" {
		a.Preset = p.preset
	}
	if a.NetworkLAN == nil {
		a.NetworkLAN = p.lan
	}
	if a.Preset != "" {
		v, err := CheckSandboxPreset(a.Preset)
		if err != nil {
			return a, err
		}
		a.Preset = v
	}
	if a.NetworkUnknown == "" {
		a.NetworkUnknown = p.unknown
	}
	if a.NetworkUnknown != "" {
		v, err := CheckNetworkUnknown(a.NetworkUnknown)
		if err != nil {
			return a, err
		}
		a.NetworkUnknown = v
	}
	if a.NetworkHold == "" {
		a.NetworkHold = p.hold
	}
	if a.NetworkHold != "" {
		v, err := CheckNetworkHold(a.NetworkHold)
		if err != nil {
			return a, err
		}
		a.NetworkHold = v
	}
	if a.NetworkAskOpen == "" {
		a.NetworkAskOpen = p.askOpen
	}
	if a.NetworkAskOpen != "" {
		v, err := CheckNetworkAskOpen(a.NetworkAskOpen)
		if err != nil {
			return a, err
		}
		a.NetworkAskOpen = v
	}
	var err error
	if a.NetworkPush, err = normalizeNetworkPush(a.NetworkPush); err != nil {
		return a, err
	}
	if a.NetworkModelTools, err = normalizeNetworkModelTools(a.NetworkModelTools); err != nil {
		return a, err
	}
	return a, nil
}

func normalizeNetworkPush(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		pt, err := ParsePushTarget(entry)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, pt.Canonical) {
			out = append(out, pt.Canonical)
		}
	}
	return out, nil
}

func normalizeNetworkModelTools(raw map[string][]string) (map[string][]string, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	out := make(map[string][]string, len(raw))
	for host, tools := range raw {
		nh, err := api.NormalizeModelToolHost(host)
		if err != nil {
			return nil, &UserError{Msg: err.Error(), Hint: configCheckHint(), Code: "model_tools_invalid", Kind: KindUsage}
		}
		for _, tool := range tools {
			name := strings.TrimSpace(tool)
			if !api.ValidModelToolGrant(name) {
				return nil, &UserError{
					Msg:  fmt.Sprintf("unknown model tool grant %q for %s", tool, nh),
					Hint: "Use web_fetch, web_search, code_execution, mcp, url_content or files.",
					Code: "model_tools_invalid",
					Kind: KindUsage,
				}
			}
			if !slices.Contains(out[nh], name) {
				out[nh] = append(out[nh], name)
			}
		}
	}
	return out, nil
}
