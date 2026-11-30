package cli

import (
	"context"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/onboard"
	"github.com/iamlakshya/simstim/internal/supply"
)

func hostPrepareCmd() *cobra.Command {
	var floor, imagesMode, rootStepMode string
	var separateAccounts, yes bool
	cmd := &cobra.Command{
		Use:   "prepare <host>",
		Short: "Probe a host, prepare its runtime and test its sandbox wall",
		Long: "Probes a saved host's sandbox capabilities, installs or repairs the pinned\n" +
			"sandbox runtime files, offers any optional one-time root setup step, pins\n" +
			"the host's wall floor and boots a short test sandbox to verify the wall.\n\n" +
			"--floor pins a weaker sandbox floor than the strongest level found.\n" +
			"--images chooses how sandbox runtime files reach the host: auto (default),\n" +
			"host or laptop. --root-step chooses what to do with optional root setup:\n" +
			"run, print or skip. --separate-accounts includes the optional root-owned\n" +
			"slot launcher step, with one sudo line that allows no arguments.",
		Example: "  " + brand.Name + " host prepare my-vps\n" +
			"  " + brand.Name + " host prepare my-vps --root-step print\n" +
			"  " + brand.Name + " host prepare my-vps --separate-accounts --root-step print\n" +
			"  " + brand.Name + " host prepare my-vps --images laptop",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var err error
			floor, imagesMode, rootStepMode, err = validateHostAddFlags(floor, imagesMode, rootStepMode, false, false, 0, false)
			if err != nil {
				return err
			}
			return runHostPrepare(cmd.Context(), ioOf(cmd).ErrOut, prompts(cmd), args[0], hostAddOpts{
				requestedFloor:   floor,
				imagesMode:       imagesMode,
				rootStepMode:     rootStepMode,
				separateAccounts: separateAccounts,
				installYes:       yes,
				skipAgents:       true,
				commandName:      "host prepare",
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&floor, "floor", "", "weakest sandbox level to pin: none, process, gvisor or microvm")
	addImages(cmd, &imagesMode, "how runtime files reach the host: auto, host or laptop")
	addRootStep(cmd, &rootStepMode, "what to do with optional root steps: run, print or skip")
	f.BoolVar(&separateAccounts, "separate-accounts", false, "include the optional root-owned slot launcher step")
	addYes(cmd, &yes, "prepare without interactive prompts (prints root steps unless --root-step is set)")
	return cmd
}

func runHostPrepare(ctx context.Context, w io.Writer, pr *prompter, name string, opts hostAddOpts) error {
	h, err := client.FindHost(name)
	if err != nil {
		return err
	}
	interactive := pr != nil && pr.on
	pctx, pcancel := context.WithTimeout(ctx, 60*time.Second)
	s, err := client.HostTransport(pctx, h, interactive)
	if err != nil {
		pcancel()
		return err
	}
	p, err := client.Probe(pctx, s)
	pcancel()
	if err != nil {
		return err
	}
	dctx, dcancel := context.WithTimeout(ctx, hostAddInitTimeout)
	stopSSHMaster(dctx, h)
	conn, err := client.Dial(dctx, h, interactive)
	dcancel()
	if err != nil {
		return err
	}
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()
	prepOut, err := prepareHostSandboxes(ctx, w, pr, s, &conn, &h, p.OS, p.Arch, opts, pr.changes())
	if err != nil {
		if isCancel(err) || ctx.Err() != nil {
			return pr.cancelOf(err)
		}
		return err
	}
	if err := client.SaveHost(ctx, h); err != nil {
		return err
	}
	printHostAddReadySummary(w, h, prepOut)
	return nil
}

func prepareLegacyHostSandboxes(ctx context.Context, w io.Writer, pr *prompter, s client.Transport, conn *client.Conn, h *client.Host, manifest api.RuntimeManifest, runtimeItems []api.RuntimeAsset, arch string, opts hostAddOpts, log *onboard.Log) (prepareOutcome, error) {
	if opts.commandName == "host prepare" || opts.separateAccounts {
		return prepareOutcome{}, &client.UserError{
			Msg:  "the helper on " + h.Name + " is too old for sandbox prepare",
			Hint: brand.Name + " host upgrade " + client.ShellQuote(h.Name),
			Code: "wall_helper_old",
			Kind: client.KindFailed,
		}
	}
	if len(runtimeItems) == 0 || !conn.HasFeature("runtime") {
		return prepareOutcome{}, nil
	}
	_, err := ensureAddRuntime(ctx, w, pr, s, conn, h, manifest, runtimeItems, arch, opts.imagesMode, nil, log)
	return prepareOutcome{}, err
}

func findLaunchManifestItem(items []api.RuntimeAsset) (api.RuntimeAsset, bool) {
	for _, it := range items {
		if it.Kind == "launch" && supply.IsLowerSHA256Hex(it.SHA256) {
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
		return false, api.RuntimeAsset{}, &client.UserError{
			Msg:  "separate accounts require a Linux host",
			Hint: "Omit --separate-accounts on non-Linux hosts.",
			Code: "unsupported_os",
			Kind: client.KindFailed,
		}
	}
	launchItem, ok := findLaunchManifestItem(runtimeItems)
	if !ok {
		archLabel := displayArchName(arch)
		return false, api.RuntimeAsset{}, &client.UserError{
			Msg:  "no signed slot launcher binary is available in this build's runtime manifest for " + archLabel,
			Hint: fmt.Sprintf("Use a release build that ships %s for %s, or omit --separate-accounts.", brand.LaunchBinary, archLabel),
			Code: "launcher_unavailable",
			Kind: client.KindFailed,
		}
	}
	if !conn.HasFeature("runtime") {
		return false, api.RuntimeAsset{}, &client.UserError{
			Msg:  "the helper on " + hostName + " is too old to stage the slot launcher",
			Hint: brand.Name + " host upgrade " + client.ShellQuote(hostName),
			Code: "wall_helper_old",
			Kind: client.KindFailed,
		}
	}
	return true, launchItem, nil
}

func planHostAddRootSteps(hostName string, capProbe api.CapProbe, rtStatus api.RuntimeStatus, rtRes client.EnsureRuntimeResult, needLauncher bool, launchItem api.RuntimeAsset, opts hostAddOpts) (client.RootStepPlan, client.RootStepOptions, error) {
	rootOpts := client.RootStepOptions{
		NitroSlots:       opts.nitroSlots,
		SeparateAccounts: opts.separateAccounts,
	}
	if needLauncher {
		staged := stagedLauncherPath(rtRes, launchItem.SHA256)
		if staged == "" {
			return client.RootStepPlan{}, rootOpts, &client.UserError{
				Msg:  fmt.Sprintf("could not locate the staged %s binary on %s", brand.LaunchBinary, hostName),
				Hint: brand.Name + " host upgrade " + client.ShellQuote(hostName),
				Code: "launcher_not_staged",
				Kind: client.KindFailed,
			}
		}
		rootOpts.LauncherSource = staged
		rootOpts.LauncherSHA256 = launchItem.SHA256
	}
	plan, err := client.PlanRootStepsWithOptions(capProbe, rtStatus, rootOpts)
	return plan, rootOpts, err
}
