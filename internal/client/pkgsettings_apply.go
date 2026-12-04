package client

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/grant"
)

// withPackageSettings fills and validates a session's package manager, microvm
// defaults, network budget and sandbox keep/shell defaults from config.toml
// when the session is walled or explicitly specifies them.
func withPackageSettings(a NewArgs) (NewArgs, error) {
	return withPackageSettingsContext(context.Background(), a)
}

func withPackageSettingsContext(ctx context.Context, a NewArgs) (NewArgs, error) {
	if len(a.Layers) > 0 {
		return withMergedPolicyLayerSettings(a)
	}
	walled := a.Wall != "" && a.Wall != "none"
	s, err := storeFromContext(ctx).LoadSettingsStrict()
	if err != nil {
		return a, err
	}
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
	a, err = applyPolicyLayers(a, s)
	if err != nil {
		return a, err
	}
	if a.PackageManagers == "" {
		a.PackageManagers = s.Sandbox.PackageManagers
	}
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
	if !a.Sudo && s.Sandbox.Sudo != nil && *s.Sandbox.Sudo && walled {
		a.Sudo = true
	}
	if !a.Docker && s.Sandbox.Docker != nil && *s.Sandbox.Docker && walled {
		a.Docker = true
	}
	if a.MinReleaseAge == "" {
		a.MinReleaseAge = s.Network.MinReleaseAge
	}
	if a.ModelBudget == 0 && s.Network.ModelBudget != nil {
		a.ModelBudget = *s.Network.ModelBudget
	}
	if a.UploadBudget == "" {
		a.UploadBudget = s.Network.UploadBudget
	}
	a, err = validateWalledPackageArgs(a)
	if err != nil {
		return a, err
	}
	if len(s.Sandbox.Env) > 0 {
		merged := maps.Clone(s.Sandbox.Env)
		maps.Copy(merged, a.SandboxEnv)
		a.SandboxEnv = merged
	}
	return a, nil
}

func withMergedPolicyLayerSettings(a NewArgs) (NewArgs, error) {
	walled := a.Wall != "" && a.Wall != "none"
	pol, err := grant.Merge(a.Layers, grant.MergeOptions{})
	if err != nil {
		return a, GrantErrToUser(err)
	}
	if len(a.Keep) == 0 && walled && len(pol.Sandbox.Keep) > 0 {
		a.Keep = slices.Clone(pol.Sandbox.Keep)
	}
	if len(a.Keep) > 0 {
		keep, err := CheckSandboxKeep(a.Keep)
		if err != nil {
			return a, err
		}
		a.Keep = keep
	}
	if a.Shell == "" && (walled || a.In != "") && pol.Sandbox.Shell != "" {
		a.Shell = pol.Sandbox.Shell
	}
	if !walled && !hasWalledSettingsOverride(a) {
		return a, nil
	}
	if a.PackageManagers == "" {
		a.PackageManagers = pol.Sandbox.PackageManagers
	}
	if pol.Sandbox.System != "" {
		sys, err := CheckSandboxSystem(pol.Sandbox.System)
		if err != nil {
			return a, err
		}
		a.KeepSystem = sys == api.SandboxSystemKeep && a.Wall == "microvm"
	}
	if a.Image == "" && pol.Sandbox.Image != "" && walled && a.Wall != "plain" {
		a.Image = pol.Sandbox.Image
	}
	if pol.Sandbox.Sudo != nil {
		a.Sudo = *pol.Sandbox.Sudo && walled
	}
	if pol.Sandbox.Docker != nil {
		a.Docker = *pol.Sandbox.Docker && walled
	}
	if a.MinReleaseAge == "" {
		a.MinReleaseAge = pol.Network.MinReleaseAge
	}
	if pol.Network.ModelBudget != nil {
		a.ModelBudget = *pol.Network.ModelBudget
	}
	if a.UploadBudget == "" {
		a.UploadBudget = pol.Network.UploadBudget
	}
	a, err = checkResolvedPolicyArgs(a, resolvedPolicy{})
	if err != nil {
		return a, err
	}
	a, err = validateWalledPackageArgs(a)
	if err != nil {
		return a, err
	}
	if len(pol.Sandbox.Env) > 0 {
		merged := maps.Clone(pol.Sandbox.Env)
		maps.Copy(merged, a.SandboxEnv)
		a.SandboxEnv = merged
	}
	return a, nil
}

func validateWalledPackageArgs(a NewArgs) (NewArgs, error) {
	lvl, err := CheckPackageManagers(a.PackageManagers)
	if err != nil {
		return a, err
	}
	a.PackageManagers = lvl
	_, age, err := CheckMinReleaseAge(a.MinReleaseAge)
	if err != nil {
		return a, err
	}
	a.MinReleaseAge = age
	if err := CheckModelBudget(a.ModelBudget); err != nil {
		return a, err
	}
	_, upBudget, err := CheckUploadBudget(a.UploadBudget)
	if err != nil {
		return a, err
	}
	a.UploadBudget = upBudget
	return a, nil
}

func hasWalledSettingsOverride(a NewArgs) bool {
	return a.PackageManagers != "" || a.MinReleaseAge != "" ||
		a.ModelBudget != 0 || a.UploadBudget != "" || len(a.SandboxEnv) > 0 ||
		a.Image != "" || a.KeepSystem || a.Docker || a.Sudo ||
		a.Preset != "" || a.Profile != "" || a.Repo != "" || a.NetworkLAN != nil || a.NetworkUnknown != "" ||
		a.NetworkHold != "" || a.NetworkAskOpen != "" ||
		len(a.NetworkAllow) > 0 || len(a.NetworkDeny) > 0 ||
		len(a.NetworkPush) > 0 || len(a.NetworkModelTools) > 0 || a.Classifier != nil
}

type resolvedPolicy struct {
	preset, profile, unknown, hold, askOpen string
	lan                                     *bool
	allow, deny, push                       []string
	modelTools                              map[string][]string
	classifier                              api.ClassifierConfig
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
	p.classifier = MergeClassifierConfig(p.classifier, ClassifierSettingsToAPI(l.Classifier))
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
		classifier: SettingsClassifier(s),
	}
	if a.Repo != "" {
		for _, pat := range MatchRepoSections(a.Repo, s.Repos) {
			p.merge(s.Repos[pat])
		}
	}
	if a.Profile != "" {
		p.profile = a.Profile
	}
	if p.profile != "" {
		pl, ok := s.Profiles[p.profile]
		if !ok {
			return a, &UserError{
				Msg:  fmt.Sprintf("unknown profile %q", p.profile),
				Hint: fmt.Sprintf("Define [profiles.%s] in config.toml or check %s config check.", p.profile, brand.Name),
				Code: "profile_not_found",
				Kind: KindNotFound,
			}
		}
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
	cls := p.classifier
	if a.Classifier != nil {
		cls = MergeClassifierConfig(cls, *a.Classifier)
	}
	if a.NetworkUnknown == "classify" || !cls.IsZero() {
		validCls, cerr := CheckClassifierConfig(cls, a.NetworkUnknown == "classify")
		if cerr != nil {
			return a, cerr
		}
		if a.NetworkUnknown == "classify" || a.Classifier != nil {
			a.Classifier = &validCls
		}
	}
	return a, nil
}
