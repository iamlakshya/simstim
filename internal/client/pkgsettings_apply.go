package client

import (
	"context"
	"maps"
	"slices"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

// withPackageSettings fills and validates a session's package manager, microvm
// defaults, network budget and sandbox keep/shell defaults from config.toml
// when the session is walled or explicitly specifies them.
func withPackageSettings(a NewArgs) (NewArgs, error) {
	return withPackageSettingsForHost(context.Background(), nil, a)
}

func withPackageSettingsContext(ctx context.Context, a NewArgs) (NewArgs, error) {
	return withPackageSettingsForHost(ctx, nil, a)
}

func withPackageSettingsForHost(ctx context.Context, h *Host, a NewArgs) (NewArgs, error) {
	if len(a.Layers) > 0 {
		return withMergedPolicyLayerSettings(a)
	}
	walled := a.Wall != "" && a.Wall != "none"
	raw, err := storeFromContext(ctx).LoadSettingsRawStrict()
	if err != nil {
		return a, err
	}
	if !walled && !hasWalledSettingsOverride(a) {
		if len(a.Keep) > 0 {
			keep, kerr := CheckSandboxKeep(a.Keep)
			if kerr != nil {
				return a, kerr
			}
			a.Keep = keep
		}
		if a.Shell == "" && a.In != "" && raw.Sandbox.Shell != "" {
			a.Shell = raw.Sandbox.Shell
		}
		return a, nil
	}
	return applyPolicyLayersForHost(a, raw, h)
}

// applyPolicyLayers resolves policy layers through the canonical
// BuildConfigLayers + grant.Merge pipeline (all -> host -> repo -> profile ->
// session), enforcing locks, repo/profile sections and session overrides.
func applyPolicyLayers(a NewArgs, s Settings) (NewArgs, error) {
	return applyPolicyLayersForHost(a, s, nil)
}

func applyPolicyLayersForHost(a NewArgs, s Settings, h *Host) (NewArgs, error) {
	sessLayer := sessionLayerFromNewArgs(a)
	layers, activeProfile, matchedRepos, err := BuildConfigLayers(s, h, a.Repo, a.Profile, sessLayer)
	if err != nil {
		return a, err
	}
	a.Layers = layers
	a.Profile = activeProfile
	if len(matchedRepos) > 0 && len(a.RepoSections) == 0 {
		a.RepoSections = matchedRepos
	}
	return withMergedPolicyLayerSettingsMode(a, true)
}

func sessionLayerFromNewArgs(a NewArgs) *api.Layer {
	var sb *api.LayerSandbox
	ensureSB := func() *api.LayerSandbox {
		if sb == nil {
			sb = &api.LayerSandbox{}
		}
		return sb
	}
	if a.Preset != "" {
		ensureSB().Preset = a.Preset
	}
	if len(a.Keep) > 0 {
		ensureSB().Keep = slices.Clone(a.Keep)
	}
	if a.Shell != "" {
		ensureSB().Shell = a.Shell
	}
	if a.PackageManagers != "" {
		ensureSB().PackageManagers = a.PackageManagers
	}
	if a.KeepSystem {
		ensureSB().System = api.SandboxSystemKeep
	}
	if a.Image != "" {
		ensureSB().Image = a.Image
	}
	if a.Sudo {
		t := true
		ensureSB().Sudo = &t
	}
	if a.Docker {
		t := true
		ensureSB().Docker = &t
	}
	if len(a.SandboxEnv) > 0 {
		ensureSB().Env = maps.Clone(a.SandboxEnv)
	}

	var nw *api.LayerNetwork
	ensureNW := func() *api.LayerNetwork {
		if nw == nil {
			nw = &api.LayerNetwork{}
		}
		return nw
	}
	if a.NetworkLAN != nil {
		v := *a.NetworkLAN
		ensureNW().LAN = &v
	}
	if a.NetworkUnknown != "" {
		ensureNW().Unknown = a.NetworkUnknown
	}
	if a.NetworkHold != "" {
		ensureNW().Hold = a.NetworkHold
	}
	if a.NetworkAskOpen != "" {
		ensureNW().AskOpen = a.NetworkAskOpen
	}
	if len(a.NetworkAllow) > 0 {
		ensureNW().Allow = slices.Clone(a.NetworkAllow)
	}
	if len(a.NetworkDeny) > 0 {
		ensureNW().Deny = slices.Clone(a.NetworkDeny)
	}
	if len(a.NetworkPush) > 0 {
		ensureNW().Push = slices.Clone(a.NetworkPush)
	}
	if len(a.NetworkModelTools) > 0 {
		ensureNW().ModelTools = cloneModelToolsMap(a.NetworkModelTools)
	}
	if a.MinReleaseAge != "" {
		ensureNW().MinReleaseAge = a.MinReleaseAge
	}
	if a.ModelBudget != 0 {
		v := a.ModelBudget
		ensureNW().ModelBudget = &v
	}
	if a.UploadBudget != "" {
		ensureNW().UploadBudget = a.UploadBudget
	}

	var cl *api.LayerClassifier
	if a.Classifier != nil {
		cl = classifierConfigToLayer(*a.Classifier)
	}
	if sb == nil && nw == nil && cl == nil {
		return nil
	}
	return &api.Layer{Kind: api.LayerSession, Sandbox: sb, Network: nw, Classifier: cl}
}

func classifierConfigToLayer(c api.ClassifierConfig) *api.LayerClassifier {
	out := &api.LayerClassifier{
		Judge:      c.Judge,
		Endpoint:   c.Endpoint,
		Model:      c.Model,
		Key:        c.Key,
		Command:    c.Command,
		Unsure:     c.Unsure,
		MaxScope:   c.MaxScope,
		Timeout:    c.Timeout,
		RDAP:       cloneBoolPtr(c.RDAP),
		Popularity: c.Popularity,
	}
	if c.Rate != 0 {
		r := c.Rate
		out.Rate = &r
	}
	return out
}

func cloneModelToolsMap(src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string][]string, len(src))
	for k, vals := range src {
		out[k] = slices.Clone(vals)
	}
	return out
}

func withMergedPolicyLayerSettings(a NewArgs) (NewArgs, error) {
	return withMergedPolicyLayerSettingsMode(a, false)
}

func withMergedPolicyLayerSettingsMode(a NewArgs, applyPolicyFields bool) (NewArgs, error) {
	walled := a.Wall != "" && a.Wall != "none"
	pol, err := grant.Merge(a.Layers, grant.MergeOptions{})
	if err != nil {
		return a, GrantErrToUser(err)
	}
	a, err = applyMergedKeepAndShell(a, pol, walled)
	if err != nil {
		return a, err
	}
	if !applyPolicyFields && !walled && !hasWalledSettingsOverride(a) {
		return a, nil
	}
	a, err = applyMergedSandboxAndBudgets(a, pol, walled)
	if err != nil {
		return a, err
	}
	if applyPolicyFields {
		a = applyMergedNetworkAndClassifier(a, pol)
	}
	a, err = validateResolvedPolicyArgs(a)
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

func applyMergedKeepAndShell(a NewArgs, pol *api.Policy, walled bool) (NewArgs, error) {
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
	return a, nil
}

func applyMergedSandboxAndBudgets(a NewArgs, pol *api.Policy, walled bool) (NewArgs, error) {
	if a.PackageManagers == "" {
		a.PackageManagers = pol.Sandbox.PackageManagers
	}
	if pol.Sandbox.System != "" {
		sys, err := CheckSandboxSystem(pol.Sandbox.System)
		if err != nil {
			return a, err
		}
		if !a.KeepSystem && sys == api.SandboxSystemKeep && a.Wall == "microvm" {
			a.KeepSystem = true
		}
	}
	if a.Image == "" && pol.Sandbox.Image != "" && walled && a.Wall != "plain" {
		a.Image = pol.Sandbox.Image
	}
	if !a.Sudo && pol.Sandbox.Sudo != nil && *pol.Sandbox.Sudo && walled {
		a.Sudo = true
	}
	if !a.Docker && pol.Sandbox.Docker != nil && *pol.Sandbox.Docker && walled {
		a.Docker = true
	}
	if a.MinReleaseAge == "" {
		a.MinReleaseAge = pol.Network.MinReleaseAge
	}
	if a.ModelBudget == 0 && pol.Network.ModelBudget != nil {
		a.ModelBudget = *pol.Network.ModelBudget
	}
	if a.UploadBudget == "" {
		a.UploadBudget = pol.Network.UploadBudget
	}
	return a, nil
}

func applyMergedNetworkAndClassifier(a NewArgs, pol *api.Policy) NewArgs {
	d := DefaultSettings()
	if pol.Sandbox.Preset != "" {
		a.Preset = pol.Sandbox.Preset
	}
	if pol.Network.LAN != nil {
		v := *pol.Network.LAN
		a.NetworkLAN = &v
	} else if a.NetworkLAN == nil {
		a.NetworkLAN = cloneBoolPtr(d.Network.LAN)
	}
	if pol.Network.Unknown != "" {
		a.NetworkUnknown = pol.Network.Unknown
	}
	if pol.Network.Hold != "" {
		a.NetworkHold = pol.Network.Hold
	} else if a.NetworkHold == "" {
		a.NetworkHold = d.Network.Hold
	}
	if pol.Network.AskOpen != "" {
		a.NetworkAskOpen = pol.Network.AskOpen
	} else if a.NetworkAskOpen == "" {
		a.NetworkAskOpen = d.Network.AskOpen
	}
	a.NetworkAllow = slices.Clone(pol.Network.Allow)
	a.NetworkDeny = slices.Clone(pol.Network.Deny)
	a.NetworkPush = slices.Clone(pol.Network.Push)
	a.NetworkModelTools = cloneModelToolsMap(pol.Network.ModelTools)
	cls := layerClassifierToAPI(pol.Classifier)
	if !cls.IsZero() {
		a.Classifier = &cls
	}
	return a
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

func validateResolvedPolicyArgs(a NewArgs) (NewArgs, error) {
	if a.Preset != "" {
		v, err := CheckSandboxPreset(a.Preset)
		if err != nil {
			return a, err
		}
		a.Preset = v
	}
	if a.NetworkUnknown != "" {
		v, err := CheckNetworkUnknown(a.NetworkUnknown)
		if err != nil {
			return a, err
		}
		a.NetworkUnknown = v
	}
	if a.NetworkHold != "" {
		v, err := CheckNetworkHold(a.NetworkHold)
		if err != nil {
			return a, err
		}
		a.NetworkHold = v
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
	var cls api.ClassifierConfig
	if a.Classifier != nil {
		cls = *a.Classifier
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
