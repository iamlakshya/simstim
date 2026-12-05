package engine

import (
	"context"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/supply/digest"
	"github.com/iamlakshya/simstim/internal/supply/launch"
)

func (e *Engine) prepareLegacyHostSandboxes(ctx context.Context, s client.Transport, conn *client.Conn, h *client.Host, manifest api.RuntimeManifest, runtimeItems []api.RuntimeAsset, arch string, req AddHostRequest, obs Observer) (AddHostPrepareResult, error) {
	if req.CommandName == "host prepare" || req.SeparateAccounts {
		return AddHostPrepareResult{}, &Error{
			Code:    "wall_helper_old",
			Kind:    client.KindFailed,
			Message: "the helper on " + h.Name + " is too old for sandbox prepare",
			Try:     Try{Action: "host upgrade", Args: []string{client.ShellQuote(h.Name)}},
		}
	}
	if len(runtimeItems) == 0 || !conn.HasFeature("runtime") {
		return AddHostPrepareResult{}, nil
	}
	rctx, rcancel := context.WithTimeout(ctx, 10*time.Minute)
	defer rcancel()
	_, err := e.EnsureHostRuntime(rctx, *h, conn, EnsureHostRuntimeRequest{
		Mode:            req.ImagesMode,
		Arch:            arch,
		Transport:       s,
		Interactive:     req.Interactive,
		RuntimeManifest: func() api.RuntimeManifest { return manifest },
	}, obs)
	return AddHostPrepareResult{}, err
}

func findLaunchManifestItem(items []api.RuntimeAsset) (api.RuntimeAsset, bool) {
	for _, it := range items {
		if it.Kind == launch.Role && digest.IsLowerSHA256Hex(it.SHA256) {
			return it, true
		}
	}
	return api.RuntimeAsset{}, false
}

func filterManifestForAdd(m api.RuntimeManifest, includeLaunch bool) api.RuntimeManifest {
	if includeLaunch {
		return m
	}
	filtered := make([]api.RuntimeAsset, 0, len(m.Items))
	for _, it := range m.Items {
		if it.Kind == "launch" {
			continue
		}
		filtered = append(filtered, it)
	}
	m.Items = filtered
	return m
}

func hasAppliedRootStep(steps []string, want string) bool {
	for _, s := range steps {
		if strings.TrimSpace(s) == want {
			return true
		}
	}
	return false
}

func stagedLauncherPath(res client.EnsureRuntimeResult, sha256Hex string) string {
	for _, f := range res.Installed {
		if f.SHA256 == sha256Hex && strings.TrimSpace(f.Path) != "" {
			return f.Path
		}
	}
	if strings.TrimSpace(res.ArtefactDir) != "" && sha256Hex != "" {
		return path.Join(res.ArtefactDir, sha256Hex)
	}
	return ""
}

func displayArchName(arch string) string {
	if strings.TrimSpace(arch) == "" {
		return "this host"
	}
	return arch
}

func resolveLauncherRequirement(conn *client.Conn, hostName, arch string, capProbe api.CapProbe, runtimeItems []api.RuntimeAsset, separateAccounts bool) (bool, api.RuntimeAsset, error) {
	if !separateAccounts || hasAppliedRootStep(capProbe.RootSteps, "launcher") {
		return false, api.RuntimeAsset{}, nil
	}
	if capProbe.OS != "" && capProbe.OS != "linux" {
		return false, api.RuntimeAsset{}, &Error{
			Code:    "unsupported_os",
			Kind:    client.KindFailed,
			Message: "separate accounts require a Linux host",
			Try:     Try{Text: "Omit --separate-accounts on non-Linux hosts."},
		}
	}
	launchItem, ok := findLaunchManifestItem(runtimeItems)
	if !ok {
		archLabel := displayArchName(arch)
		return false, api.RuntimeAsset{}, &Error{
			Code: "launcher_unavailable",
			Kind: client.KindFailed,
			Message: fmt.Sprintf(
				"separate accounts are not available in this release build (%s for %s ships separately while waiting for an outside security review)",
				brand.LaunchBinary, archLabel,
			),
			Try: Try{Text: "Omit --separate-accounts to prepare this host without separate slot accounts, or build from source with a launcher manifest to test it."},
		}
	}
	if !conn.HasFeature("runtime") {
		return false, api.RuntimeAsset{}, &Error{
			Code:    "wall_helper_old",
			Kind:    client.KindFailed,
			Message: "the helper on " + hostName + " is too old to stage the slot launcher",
			Try:     Try{Action: "host upgrade", Args: []string{client.ShellQuote(hostName)}},
		}
	}
	return true, launchItem, nil
}

func planHostAddRootSteps(hostName string, capProbe api.CapProbe, rtStatus api.RuntimeStatus, rtRes client.EnsureRuntimeResult, needLauncher bool, launchItem api.RuntimeAsset, req AddHostRequest) (client.RootStepPlan, client.RootStepOptions, error) {
	rootOpts := client.RootStepOptions{
		NitroSlots:       req.NitroSlots,
		SeparateAccounts: req.SeparateAccounts,
	}
	if needLauncher {
		staged := stagedLauncherPath(rtRes, launchItem.SHA256)
		if staged == "" {
			return client.RootStepPlan{}, rootOpts, &Error{
				Code:    "launcher_not_staged",
				Kind:    client.KindFailed,
				Message: fmt.Sprintf("could not locate the staged %s binary on %s", brand.LaunchBinary, hostName),
				Try:     Try{Action: "host upgrade", Args: []string{safeHostHintArg(hostName)}},
			}
		}
		rootOpts.LauncherSource = staged
		rootOpts.LauncherSHA256 = launchItem.SHA256
	}
	plan, err := client.PlanRootStepsWithOptions(capProbe, rtStatus, rootOpts)
	return plan, rootOpts, err
}
