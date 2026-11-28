package host

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

type walledSettings struct {
	pkgLevel     string
	minAge       string
	modelBudget  int64
	uploadBudget string
	idleStop     string
	preset       string
	lan          *bool
	unknown      string
	hold         string
	askOpen      string
	allow        []string
	deny         []string
}

func checkWalledSettings(a NewArgs) (walledSettings, error) {
	if err := checkMicroVMOnlyOptions(a); err != nil {
		return walledSettings{}, err
	}
	pkgLevel, err := api.ParsePackageManagers(a.PackageManagers)
	if err != nil {
		return walledSettings{}, UserError("package_level_invalid", api.PackageLevelMessage(a.PackageManagers), api.PackageLevelHint)
	}
	_, minAge, err := api.ParseMinReleaseAge(a.MinReleaseAge)
	if err != nil {
		return walledSettings{}, UserError("release_age_invalid", api.ReleaseAgeMessage(a.MinReleaseAge), api.ReleaseAgeHint)
	}
	if err := api.CheckModelBudget(a.ModelBudget); err != nil {
		return walledSettings{}, UserError("model_budget_invalid", api.ModelBudgetMessage(a.ModelBudget), api.ModelBudgetHint)
	}
	_, canonUpload, err := api.ParseUploadBudget(a.UploadBudget)
	if err != nil {
		return walledSettings{}, UserError("upload_budget_invalid", api.UploadBudgetMessage(a.UploadBudget), api.UploadBudgetHint)
	}
	idleDur, err := ParseIdleStop(a.IdleStop)
	if err != nil {
		return walledSettings{}, UserError("bad_idle_stop", err.Error(), "Set [sandbox] idle_stop to a duration of 1m or more (such as 30m or 2h), or never.")
	}
	canonIdle := ""
	if idleDur > 0 {
		canonIdle = strings.TrimSpace(a.IdleStop)
	}
	preset, err := api.ParseSandboxPreset(a.Preset)
	if err != nil {
		return walledSettings{}, UserError("preset_invalid", api.SandboxPresetMessage(a.Preset), api.SandboxPresetHint)
	}
	unknown, err := api.ParseNetworkUnknown(a.NetworkUnknown)
	if err != nil {
		return walledSettings{}, UserError("network_unknown_invalid", api.NetworkUnknownMessage(a.NetworkUnknown), api.NetworkUnknownHint)
	}
	_, hold, err := api.ParseNetworkHold(a.NetworkHold)
	if err != nil {
		return walledSettings{}, UserError("network_hold_invalid", api.NetworkHoldMessage(a.NetworkHold), api.NetworkHoldHint)
	}
	_, askOpen, err := api.ParseNetworkAskOpen(a.NetworkAskOpen)
	if err != nil {
		return walledSettings{}, UserError("network_ask_open_invalid", api.NetworkAskOpenMessage(a.NetworkAskOpen), api.NetworkAskOpenHint)
	}
	return walledSettings{
		pkgLevel:     pkgLevel,
		minAge:       minAge,
		modelBudget:  a.ModelBudget,
		uploadBudget: canonUpload,
		idleStop:     canonIdle,
		preset:       preset,
		lan:          a.NetworkLAN,
		unknown:      unknown,
		hold:         hold,
		askOpen:      askOpen,
		allow:        a.NetworkAllow,
		deny:         a.NetworkDeny,
	}, nil
}

// checkMicroVMOnlyOptions refuses microvm-only options (sandbox.sudo, --docker,
// --keep-system) on weaker walls and --image on unwalled sessions (spec 7.5,
// 9.1, 17.10, decision 0061).
func checkMicroVMOnlyOptions(a NewArgs) error {
	if a.Wall == "microvm" {
		return nil
	}
	wallName := a.Wall
	if wallName == "" {
		wallName = "none"
	}
	if a.Sudo {
		return UserError("sudo_wall",
			"sandbox.sudo needs a microvm sandbox, and this session runs at "+wallName,
			"Use a microvm sandbox, or turn sandbox.sudo off in config.toml.")
	}
	if a.Docker {
		return UserError("docker_wall",
			"--docker needs a microvm sandbox, and this session runs at "+wallName,
			"Use a microvm sandbox, or omit --docker.")
	}
	if a.KeepSystem {
		return UserError("keep_system_wall",
			"--keep-system needs a microvm sandbox, and this session runs at "+wallName,
			"Use a microvm sandbox, or omit --keep-system.")
	}
	if a.Image != "" && a.Wall != "gvisor" && a.Wall != "process" {
		return UserError("image_wall",
			"--image needs a sandbox wall, and this session runs at "+wallName,
			"Use --wall process, --wall gvisor or --wall microvm, or omit --image.")
	}
	return nil
}

// buildSessionPolicyTOML serialises the initial session network policy passed
// to the egress process on start.
func buildSessionPolicyTOML(preset string, ws walledSettings) string {
	if ws.preset != "" {
		preset = ws.preset
	}
	var b strings.Builder
	b.WriteString("[sandbox]\n")
	fmt.Fprintf(&b, "preset = %s\n", strconv.Quote(preset))
	if ws.pkgLevel != "" {
		fmt.Fprintf(&b, "package_managers = %s\n", strconv.Quote(ws.pkgLevel))
	}
	b.WriteString("\n[network]\n")
	if ws.lan != nil {
		fmt.Fprintf(&b, "lan = %t\n", *ws.lan)
	}
	if ws.unknown != "" {
		fmt.Fprintf(&b, "unknown = %s\n", strconv.Quote(ws.unknown))
	}
	if ws.hold != "" {
		fmt.Fprintf(&b, "hold = %s\n", strconv.Quote(ws.hold))
	}
	if ws.askOpen != "" {
		fmt.Fprintf(&b, "ask_open = %s\n", strconv.Quote(ws.askOpen))
	}
	if len(ws.allow) > 0 {
		writeTOMLStringArray(&b, "allow", ws.allow)
	}
	if len(ws.deny) > 0 {
		writeTOMLStringArray(&b, "deny", ws.deny)
	}
	if ws.minAge != "" {
		fmt.Fprintf(&b, "min_release_age = %s\n", strconv.Quote(ws.minAge))
	}
	if ws.modelBudget > 0 {
		fmt.Fprintf(&b, "model_budget = %d\n", ws.modelBudget)
	}
	if ws.uploadBudget != "" {
		fmt.Fprintf(&b, "upload_budget = %s\n", strconv.Quote(ws.uploadBudget))
	}
	return b.String()
}

func writeTOMLStringArray(b *strings.Builder, key string, vals []string) {
	b.WriteString(key)
	b.WriteString(" = [")
	for i, v := range vals {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strconv.Quote(v))
	}
	b.WriteString("]\n")
}
