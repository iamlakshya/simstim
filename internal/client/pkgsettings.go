package client

import (
	"slices"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/sandbox"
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
			Code: "preset_invalid",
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
	if s.Network.ModelBudget != nil {
		if err := CheckModelBudget(*s.Network.ModelBudget); err != nil {
			return err
		}
	}
	if _, _, err := CheckUploadBudget(s.Network.UploadBudget); err != nil {
		return err
	}
	if _, err := CheckClassifierConfig(SettingsClassifier(s), s.Network.Unknown == "classify"); err != nil {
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
		clean, err := sandbox.CheckKeepPath(raw)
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
