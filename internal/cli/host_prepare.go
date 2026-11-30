package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/onboard"
	"github.com/iamlakshya/simstim/internal/wall"
)

type hostAddOpts struct {
	hostKey          string
	requestedFloor   string
	imagesMode       string
	rootStepMode     string
	nitroSlots       int
	separateAccounts bool
	noSandbox        bool
	installYes       bool
	skipAgents       bool
	asJSON           bool
	outcome          *hostAddOutcome
	commandName      string
}

type prepareOutcome struct {
	attempted      bool
	floor          string
	level          string
	arch           string
	memForSessions int64
	bootFailed     bool
	rootStep       string
	rootStepScript string
}

func validateHostAddFlags(floor, imagesMode, rootStepMode string, noSandbox, separateAccounts bool, nitroSlots int, nitroSlotsSet bool) (outFloor, outImages, outRootStep string, err error) {
	if floor != "" {
		lvl, perr := wall.ParseLevel(floor)
		if perr != nil {
			return "", "", "", &client.UserError{
				Msg:  fmt.Sprintf("--floor: %v", perr),
				Hint: "Pass none, process, gvisor or microvm.",
				Code: "bad_value",
				Kind: client.KindUsage,
			}
		}
		outFloor = lvl.String()
	}
	if imagesMode != "" {
		parsed, perr := api.ParseImagesFetch(imagesMode)
		if perr != nil {
			return "", "", "", &client.UserError{
				Msg:  fmt.Sprintf("--images: %v", perr),
				Hint: "Pass auto, host or laptop.",
				Code: "bad_value",
				Kind: client.KindUsage,
			}
		}
		outImages = parsed
	}
	if outRootStep, err = parseAddRootStepFlag(rootStepMode); err != nil {
		return "", "", "", err
	}
	if nitroSlotsSet && nitroSlots <= 0 {
		return "", "", "", &client.UserError{
			Msg:  fmt.Sprintf("--nitro-slots must be a whole number above 0, not %d", nitroSlots),
			Hint: "Pass a positive whole number such as --nitro-slots 16.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	if noSandbox && (outFloor != "" || outRootStep != "" || nitroSlotsSet || separateAccounts) {
		return "", "", "", &client.UserError{
			Msg:  "--no-sandbox cannot be combined with --floor, --root-step, --nitro-slots or --separate-accounts",
			Hint: "Drop --no-sandbox, or drop --floor, --root-step, --nitro-slots and --separate-accounts.",
			Code: "bad_flag",
			Kind: client.KindUsage,
		}
	}
	return outFloor, outImages, outRootStep, nil
}

func parseAddRootStepFlag(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case "", "run", "print", "skip":
		return mode, nil
	default:
		return "", &client.UserError{
			Msg:  fmt.Sprintf("--root-step must be run, print or skip, not %q", raw),
			Hint: "Pass --root-step run, --root-step print or --root-step skip.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
}

var (
	hostAddInitTimeout = 60 * time.Second
	hostAddRPCTimeout  = 30 * time.Second
	prepareSandboxBoot = func(ctx context.Context, conn *client.Conn, a api.PrepareArgs) (api.PrepareResult, error) {
		return conn.Prepare(ctx, a)
	}
)

func firstRuntimeURL(items []api.RuntimeAsset) string {
	if len(items) == 0 {
		return ""
	}
	return items[0].URL
}

func capProbeWithTimeout(ctx context.Context, conn *client.Conn, releaseURL string) (api.CapProbe, error) {
	pctx, cancel := context.WithTimeout(ctx, hostAddRPCTimeout)
	defer cancel()
	return conn.CapProbe(pctx, releaseURL)
}

// prepareHostSandboxes runs host add's prepare flow in order: sandbox probe,
// runtime delivery, optional root step, and sandbox.prepare test boot
// (isolation spec 14.2.1, 14.3, 14.4).
func prepareHostSandboxes(ctx context.Context, w io.Writer, pr *prompter, s client.Transport, conn **client.Conn, h *client.Host, osName, arch string, opts hostAddOpts, log *onboard.Log) (prepareOutcome, error) {
	if opts.noSandbox || *conn == nil {
		return prepareOutcome{}, nil
	}
	manifest := filterManifestForAdd(runtimeManifestFunc(), opts.separateAccounts)
	var runtimeItems []api.RuntimeAsset
	if osName == "" || osName == "linux" {
		runtimeItems = manifest.ItemsForArch(arch)
	}
	if !(*conn).HasFeature("sandbox") {
		return prepareLegacyHostSandboxes(ctx, w, pr, s, *conn, h, manifest, runtimeItems, arch, opts, log)
	}
	out := prepareOutcome{attempted: true}
	requestedFloor := opts.requestedFloor
	rtStatus := client.RuntimeStatusFromManifest(manifest, arch)

	// 1. Sandbox probe.
	capProbe, err := capProbeWithTimeout(ctx, *conn, firstRuntimeURL(runtimeItems))
	if err != nil {
		return out, err
	}
	out.memForSessions = capProbe.MemForSessions
	fmt.Fprintln(w)
	printSandboxesBlock(w, w, h.Name, capProbe, requestedFloor)

	needLauncher, launchItem, err := resolveLauncherRequirement(*conn, h.Name, arch, capProbe, runtimeItems, opts.separateAccounts)
	if err != nil {
		return out, err
	}

	// 2. Runtime delivery.
	var rtRes client.EnsureRuntimeResult
	capProbe, rtRes, err = deliverAddRuntime(ctx, w, pr, s, *conn, h, manifest, runtimeItems, arch, opts.imagesMode, capProbe, log)
	if err != nil {
		return out, err
	}
	out.memForSessions = capProbe.MemForSessions

	// 3. Optional root step.
	plan, rootOpts, err := planHostAddRootSteps(h.Name, capProbe, rtStatus, rtRes, needLauncher, launchItem, opts)
	if err != nil {
		return out, err
	}
	if len(plan.Steps) > 0 && (plan.UnlocksLevel != "" || opts.rootStepMode != "" || opts.nitroSlots > 0 || opts.separateAccounts) {
		applied, rootMode, rootScript, rerr := handleAddRootStep(ctx, w, pr, s, conn, h, capProbe, plan, opts, log)
		if rerr != nil {
			return out, rerr
		}
		out.rootStep = rootMode
		out.rootStepScript = rootScript
		if applied && !plan.NeedsReboot {
			if refreshed, perr := capProbeWithTimeout(ctx, *conn, ""); perr == nil {
				capProbe = refreshed
				out.memForSessions = capProbe.MemForSessions
				if nextPlan, perr := client.PlanRootStepsWithOptions(capProbe, rtStatus, rootOpts); perr == nil {
					plan = nextPlan
				}
			}
		}
	}

	// 4. Floor check and test boot.
	targetLevel, nowLevel, afterRoot, err := resolveAddWallFloor(h.Name, requestedFloor, capProbe, plan)
	if err != nil {
		return out, err
	}
	out.level = nowLevel
	h.WallFloor = targetLevel
	return runAddTestBoot(ctx, w, *conn, h, capProbe, manifest, arch, targetLevel, nowLevel, afterRoot, out), nil
}

func ensureAddRuntime(ctx context.Context, w io.Writer, pr *prompter, s client.Transport, conn *client.Conn, h *client.Host, manifest api.RuntimeManifest, runtimeItems []api.RuntimeAsset, arch, imagesMode string, probe *api.CapProbe, log *onboard.Log) (client.EnsureRuntimeResult, error) {
	if len(runtimeItems) == 0 || !conn.HasFeature("runtime") {
		return client.EnsureRuntimeResult{}, nil
	}
	rctx, rcancel := context.WithTimeout(ctx, 10*time.Minute)
	defer rcancel()
	rtRes, err := client.EnsureRuntime(rctx, conn, client.EnsureRuntimeOptions{
		Mode:        imagesMode,
		Manifest:    manifest,
		Arch:        arch,
		Probe:       probe,
		Transport:   s,
		Interactive: pr != nil && pr.on,
		Out:         w,
	})
	if err != nil {
		return client.EnsureRuntimeResult{}, err
	}
	if len(rtRes.Installed) > 0 {
		log.Add("installed runtime files on %s", h.Name)
	}
	return rtRes, nil
}

func deliverAddRuntime(ctx context.Context, w io.Writer, pr *prompter, s client.Transport, conn *client.Conn, h *client.Host, manifest api.RuntimeManifest, runtimeItems []api.RuntimeAsset, arch, imagesMode string, capProbe api.CapProbe, log *onboard.Log) (api.CapProbe, client.EnsureRuntimeResult, error) {
	rtRes, err := ensureAddRuntime(ctx, w, pr, s, conn, h, manifest, runtimeItems, arch, imagesMode, &capProbe, log)
	if err != nil {
		return capProbe, rtRes, err
	}
	if len(rtRes.Installed) > 0 {
		if refreshed, perr := capProbeWithTimeout(ctx, conn, ""); perr == nil {
			capProbe = refreshed
		}
	}
	return capProbe, rtRes, nil
}

func resolveAddWallFloor(hostName, requestedFloor string, capProbe api.CapProbe, plan client.RootStepPlan) (target, nowLevel, afterRoot string, err error) {
	nowLevel, afterRoot = api.LevelsFor(capProbe, api.RuntimeStatus{})
	if nowLevel == "" {
		nowLevel = api.LevelNone
	}
	if afterRoot == "" {
		afterRoot = nowLevel
	}
	if plan.UnlocksLevel != "" && afterRoot == nowLevel {
		afterRoot = plan.UnlocksLevel
	}
	best, _ := wall.ParseLevel(nowLevel)
	if requestedFloor == "" {
		return best.String(), nowLevel, afterRoot, nil
	}
	want, perr := wall.ParseLevel(requestedFloor)
	if perr != nil {
		return "", nowLevel, afterRoot, &client.UserError{
			Msg:  fmt.Sprintf("--floor: %v", perr),
			Hint: "Pass none, process, gvisor or microvm.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	if want > best {
		return "", nowLevel, afterRoot, &client.UserError{
			Msg:  fmt.Sprintf("%s can run up to %s, so --floor cannot be %s", hostName, best, want),
			Hint: fmt.Sprintf("Pass --floor %s, or omit --floor to pin %s.", best, best),
			Code: "wall_floor",
			Kind: client.KindRefused,
		}
	}
	return want.String(), nowLevel, afterRoot, nil
}

func runAddTestBoot(ctx context.Context, w io.Writer, conn *client.Conn, h *client.Host, capProbe api.CapProbe, manifest api.RuntimeManifest, arch, targetLevel, nowLevel, afterRoot string, out prepareOutcome) prepareOutcome {
	rtLabel := latestRuntimeLabel(capProbe, manifest)
	hostArch := firstNonEmpty(capProbe.Arch, arch)
	out.arch = hostArch
	if targetLevel == api.LevelNone || !conn.HasFeature(api.FeaturePrepare) {
		lvl := targetLevel
		if targetLevel == api.LevelNone {
			lvl = nowLevel
		}
		out.floor = targetLevel
		h.Prepared = &client.HostPrepared{
			Level:          lvl,
			LevelAfterRoot: afterRoot,
			Runtime:        rtLabel,
			Arch:           hostArch,
			MemTotal:       capProbe.MemTotal,
			PreparedAt:     time.Now().UTC(),
		}
		return out
	}

	pctx, pcancel := context.WithTimeout(ctx, 90*time.Second)
	prepRes, perr := prepareSandboxBoot(pctx, conn, api.PrepareArgs{Level: targetLevel})
	pcancel()
	if perr != nil {
		r := describe(perr, nil)
		fmt.Fprintf(w, "  ✕ %s test sandbox failed: %s\n", targetLevel, r.msg)
		if r.try != "" {
			fmt.Fprintf(w, "    Try: %s\n", r.try)
		}
		// A failed test boot pins no floor; the host is still saved (spec 14.3).
		h.WallFloor = ""
		h.Prepared = nil
		out.bootFailed = true
		out.floor = ""
		return out
	}
	prepRes = client.CleanPrepareResult(prepRes)
	fmt.Fprintf(w, "  ✓ %s walls ready: a test sandbox booted in %s and was deleted\n",
		targetLevel, formatBootDuration(prepRes.BootMS))
	memTotal := capProbe.MemTotal
	if prepRes.MemTotal > 0 {
		memTotal = prepRes.MemTotal
	}
	out.floor = targetLevel
	h.Prepared = &client.HostPrepared{
		Level:          targetLevel,
		LevelAfterRoot: afterRoot,
		Runtime:        firstNonEmpty(prepRes.Runtime, rtLabel),
		Arch:           firstNonEmpty(prepRes.Arch, hostArch),
		MemTotal:       memTotal,
		PreparedAt:     time.Now().UTC(),
	}
	return out
}

func formatBootDuration(ms int64) string {
	if ms < 1000 {
		if ms <= 0 {
			return "<1ms"
		}
		return fmt.Sprintf("%dms", ms)
	}
	return fmt.Sprintf("%.1fs", float64(ms)/1000)
}

func latestRuntimeLabel(p api.CapProbe, manifest api.RuntimeManifest) string {
	if len(p.Runtimes) > 0 {
		return p.Runtimes[len(p.Runtimes)-1]
	}
	return strings.TrimSpace(manifest.Runtime)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func printHostAddReadySummary(w io.Writer, h client.Host, out prepareOutcome) {
	if out.bootFailed {
		fmt.Fprintf(w, "\n%s is saved without a wall floor yet. Check `%s host doctor %s`, or run `%s`.\n",
			h.Name, brand.Name, client.ShellQuote(h.Name), brand.Name)
		return
	}
	hostArg := shellWord(h.Name)
	if out.attempted && out.floor != "" {
		room := out.memForSessions / (4 << 30)
		if room > 0 {
			unit := "sandboxes"
			if room == 1 {
				unit = "sandbox"
			}
			fmt.Fprintf(w, "\n%s is ready. Floor: %s, room for %d %s of 4 GiB. Start a session with `%s run --host %s claude`, or run `%s`.\n",
				h.Name, out.floor, room, unit, brand.Name, hostArg, brand.Name)
			return
		}
		fmt.Fprintf(w, "\n%s is ready. Floor: %s. Start a session with `%s run --host %s claude`, or run `%s`.\n",
			h.Name, out.floor, brand.Name, hostArg, brand.Name)
		return
	}
	fmt.Fprintf(w, "\n%s is ready. Start a session with `%s run --host %s claude`, or run `%s`.\n",
		h.Name, brand.Name, hostArg, brand.Name)
}
