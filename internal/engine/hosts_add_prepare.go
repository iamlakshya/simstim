package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// EnsureHostRuntimeRequest configures Engine.EnsureHostRuntime for on-demand
// runtime delivery during host add or the launcher wizard.
type EnsureHostRuntimeRequest struct {
	Mode            string
	Arch            string
	Probe           *api.CapProbe
	Transport       client.Transport
	Interactive     bool
	RPCTimeout      time.Duration
	RuntimeManifest func() api.RuntimeManifest
}

// EnsureHostRuntimeResult summarises Engine.EnsureHostRuntime.
type EnsureHostRuntimeResult struct {
	Status          api.RuntimeStatus
	RuntimeLabel    string
	Installed       int
	Raw             client.EnsureRuntimeResult
	ProbeRefreshErr error
}

// PrepareHost runs the standalone `host prepare` flow on an already-saved host
// under e's Store: probe, dial, sandbox prepare (including optional launcher
// staging and root steps) and save the updated floor and prepared record.
func (e *Engine) PrepareHost(ctx context.Context, hostName string, req AddHostRequest, obs Observer) (AddHostResult, error) {
	obs = SafeObserver(obs)
	cctx := e.clientCtx(ctx)
	if _, err := e.store.FindHost(hostName); err != nil {
		return AddHostResult{}, err
	}
	unlock, err := e.store.LockHost(cctx, hostName, "host prepare")
	if err != nil {
		return AddHostResult{}, FromError(err)
	}
	defer unlock()
	h, err := e.store.FindHost(hostName)
	if err != nil {
		return AddHostResult{}, err
	}
	prev := cloneHost(h)
	pctx, pcancel := context.WithTimeout(cctx, 60*time.Second)
	s, err := client.HostTransport(pctx, h, req.Interactive)
	if err != nil {
		pcancel()
		return AddHostResult{}, err
	}
	p, err := client.Probe(pctx, s)
	pcancel()
	if err != nil {
		return AddHostResult{}, err
	}
	initTimeout := req.InitTimeout
	if initTimeout <= 0 {
		initTimeout = defaultHostAddInitTimeout
	}
	rpcTimeout := req.RPCTimeout
	if rpcTimeout <= 0 {
		rpcTimeout = defaultHostAddRPCTimeout
	}
	dctx, dcancel := context.WithTimeout(cctx, initTimeout)
	e.RefreshSSHMaster(dctx, h)
	conn, err := client.Dial(dctx, h, req.Interactive)
	dcancel()
	if err != nil {
		return AddHostResult{}, err
	}
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()
	if strings.TrimSpace(req.CommandName) == "" {
		req.CommandName = "host prepare"
	}
	prepRes, err := e.prepareHostSandboxes(cctx, s, &conn, &h, p.OS, p.Arch, req, rpcTimeout, obs)
	if err != nil {
		return AddHostResult{Host: h, Prepare: prepRes}, err
	}
	if err := e.store.SaveHostIfUnchanged(cctx, &prev, h); err != nil {
		return AddHostResult{Host: h, Prepare: prepRes}, FromError(err)
	}
	return AddHostResult{Host: h, OS: p.OS, Arch: firstNonEmpty(prepRes.Arch, p.Arch), Prepare: prepRes}, nil
}

// EnsureHostRuntime checks and installs pinned runtime artefacts on h using
// e's Store and wired runtime manifest, refreshing *req.Probe if files were
// installed. Shared by Engine.AddHost and the launcher wizard.
func (e *Engine) EnsureHostRuntime(ctx context.Context, h client.Host, conn *client.Conn, req EnsureHostRuntimeRequest, obs Observer) (EnsureHostRuntimeResult, error) {
	obs = SafeObserver(obs)
	cctx := e.clientCtx(ctx)
	manifest := e.getRuntimeManifest(req.RuntimeManifest)
	rtStatus := client.RuntimeStatusFromManifest(manifest, req.Arch)
	label := strings.TrimSpace(manifest.Runtime)
	items := manifest.ItemsForArch(req.Arch)
	if conn == nil || !conn.HasFeature("runtime") || len(items) == 0 {
		return EnsureHostRuntimeResult{Status: rtStatus, RuntimeLabel: label}, nil
	}
	tr := req.Transport
	if tr == nil {
		var err error
		tr, err = client.HostTransport(cctx, h, req.Interactive)
		if err != nil {
			return EnsureHostRuntimeResult{Status: rtStatus, RuntimeLabel: label}, err
		}
	}
	progress := newProgressStepWriter(obs, "host.runtime.progress")
	res, err := client.EnsureRuntime(cctx, conn, client.EnsureRuntimeOptions{
		Mode:        req.Mode,
		Manifest:    manifest,
		Arch:        req.Arch,
		Probe:       req.Probe,
		Transport:   tr,
		Interactive: req.Interactive,
		Out:         progress,
	})
	progress.Flush()
	if err != nil {
		return EnsureHostRuntimeResult{Status: rtStatus, RuntimeLabel: label}, err
	}
	var probeRefreshErr error
	if len(res.Installed) > 0 {
		obs.Step(Step{
			ID:      "host.runtime",
			State:   StepDone,
			Message: "installed runtime files on " + h.Name,
			Detail:  map[string]any{"host": h.Name, "installed": len(res.Installed)},
		})
		if req.Probe != nil {
			timeout := req.RPCTimeout
			if timeout <= 0 {
				timeout = defaultHostAddRPCTimeout
			}
			if refreshed, perr := capProbeWithTimeout(cctx, conn, "", timeout); perr == nil {
				*req.Probe = refreshed
			} else {
				probeRefreshErr = perr
				obs.Step(Step{
					ID:      "host.runtime.reprobe",
					State:   StepWarn,
					Message: fmt.Sprintf("Could not refresh sandbox probe on %s after installing runtimes: %v.", h.Name, perr),
					Detail:  map[string]any{"host": h.Name, "error": perr.Error()},
				})
			}
		}
	}
	return EnsureHostRuntimeResult{
		Status:          rtStatus,
		RuntimeLabel:    label,
		Installed:       len(res.Installed),
		Raw:             res,
		ProbeRefreshErr: probeRefreshErr,
	}, nil
}

func (e *Engine) prepareHostSandboxes(ctx context.Context, s client.Transport, conn **client.Conn, h *client.Host, osName, arch string, req AddHostRequest, rpcTimeout time.Duration, obs Observer) (AddHostPrepareResult, error) {
	if req.NoSandbox || *conn == nil {
		return AddHostPrepareResult{}, nil
	}
	manifest := filterManifestForAdd(e.getRuntimeManifest(req.RuntimeManifest), req.SeparateAccounts)
	var runtimeItems []api.RuntimeAsset
	if osName == "" || osName == "linux" {
		runtimeItems = manifest.ItemsForArch(arch)
	}
	if !(*conn).HasFeature("sandbox") {
		return e.prepareLegacyHostSandboxes(ctx, s, *conn, h, manifest, runtimeItems, arch, req, obs)
	}

	out := AddHostPrepareResult{Attempted: true}
	requestedFloor := req.RequestedFloor
	rtStatus := client.RuntimeStatusFromManifest(manifest, arch)

	// 1. Sandbox probe.
	capProbe, err := capProbeWithTimeout(ctx, *conn, firstRuntimeURL(runtimeItems), rpcTimeout)
	if err != nil {
		return out, err
	}
	out.MemForSessions = capProbe.MemForSessions
	obs.Step(Step{
		ID:    "host.sandbox.probe",
		State: StepDone,
		Detail: map[string]any{
			"host":  h.Name,
			"probe": capProbe,
			"floor": requestedFloor,
		},
	})

	needLauncher, launchItem, err := resolveLauncherRequirement(*conn, h.Name, arch, capProbe, runtimeItems, req.SeparateAccounts)
	if err != nil {
		return out, err
	}

	// 2. Runtime delivery.
	var rtRes EnsureHostRuntimeResult
	var installedRT api.RuntimeStatus
	if len(runtimeItems) > 0 && (*conn).HasFeature("runtime") {
		rctx, rcancel := context.WithTimeout(ctx, 10*time.Minute)
		var rerr error
		rtRes, rerr = e.EnsureHostRuntime(rctx, *h, *conn, EnsureHostRuntimeRequest{
			Mode:            req.ImagesMode,
			Arch:            arch,
			Probe:           &capProbe,
			Transport:       s,
			Interactive:     req.Interactive,
			RPCTimeout:      rpcTimeout,
			RuntimeManifest: func() api.RuntimeManifest { return manifest },
		}, obs)
		rcancel()
		if rerr != nil {
			return out, rerr
		}
		installedRT = rtStatus
	}
	probeRefreshErr := rtRes.ProbeRefreshErr
	out.MemForSessions = capProbe.MemForSessions

	// 3. Optional root step.
	plan, rootOpts, err := planHostAddRootSteps(h.Name, capProbe, rtStatus, rtRes.Raw, needLauncher, launchItem, req)
	if err != nil {
		return out, err
	}
	if len(plan.Steps) > 0 && (plan.UnlocksLevel != "" || req.RootStepMode != "" || req.NitroSlots > 0 || req.SeparateAccounts) {
		applied, rootMode, rootScript, rerr := e.handleAddRootStep(ctx, s, conn, h, capProbe, plan, req, obs)
		if rerr != nil {
			return out, rerr
		}
		out.RootStep = rootMode
		out.RootStepScript = rootScript
		if applied && !plan.NeedsReboot {
			capProbe, plan, probeRefreshErr = refreshProbeAfterRootStep(ctx, *conn, h.Name, capProbe, rtStatus, plan, rootOpts, rpcTimeout, obs)
			out.MemForSessions = capProbe.MemForSessions
		}
	}
	if probeRefreshErr != nil && requestedFloor != "" {
		return out, FromError(probeRefreshErr)
	}

	// 4. Floor check and test boot.
	targetLevel, nowLevel, afterRoot, err := resolveAddWallFloor(h.Name, requestedFloor, capProbe, installedRT, plan)
	if err != nil {
		return out, err
	}
	out.Level = nowLevel
	h.WallFloor = targetLevel
	return e.runAddTestBoot(ctx, *conn, h, capProbe, manifest, arch, targetLevel, nowLevel, afterRoot, probeRefreshErr != nil, out, req.PrepareSandbox, obs), nil
}

func refreshProbeAfterRootStep(ctx context.Context, conn *client.Conn, hostName string, capProbe api.CapProbe, rtStatus api.RuntimeStatus, plan client.RootStepPlan, rootOpts client.RootStepOptions, rpcTimeout time.Duration, obs Observer) (api.CapProbe, client.RootStepPlan, error) {
	refreshed, perr := capProbeWithTimeout(ctx, conn, "", rpcTimeout)
	if perr != nil {
		obs.Step(Step{
			ID:      "host.root_step.reprobe",
			State:   StepWarn,
			Message: fmt.Sprintf("Could not refresh sandbox probe on %s after root step: %v.", hostName, perr),
			Detail:  map[string]any{"host": hostName, "error": perr.Error()},
		})
		return capProbe, plan, perr
	}
	nextPlan, rperr := client.PlanRootStepsWithOptions(refreshed, rtStatus, rootOpts)
	if rperr != nil {
		obs.Step(Step{
			ID:      "host.root_step.replan",
			State:   StepWarn,
			Message: fmt.Sprintf("Could not re-plan root steps on %s after applying them: %v.", hostName, rperr),
			Detail:  map[string]any{"host": hostName, "error": rperr.Error()},
		})
		return refreshed, plan, rperr
	}
	return refreshed, nextPlan, nil
}

func firstRuntimeURL(items []api.RuntimeAsset) string {
	if len(items) == 0 {
		return ""
	}
	return items[0].URL
}

func capProbeWithTimeout(ctx context.Context, conn *client.Conn, releaseURL string, timeout time.Duration) (api.CapProbe, error) {
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return conn.CapProbe(pctx, releaseURL)
}

func resolveAddWallFloor(hostName, requestedFloor string, capProbe api.CapProbe, rtStatus api.RuntimeStatus, plan client.RootStepPlan) (target, nowLevel, afterRoot string, err error) {
	nowLevel, afterRoot = api.LevelsFor(capProbe, rtStatus)
	if nowLevel == "" {
		nowLevel = api.LevelNone
	}
	if afterRoot == "" {
		afterRoot = nowLevel
	}
	if plan.UnlocksLevel != "" && afterRoot == nowLevel {
		afterRoot = plan.UnlocksLevel
	}
	bestName, bestRank, _ := api.ParseWallLevel(nowLevel)
	if requestedFloor == "" {
		return bestName, nowLevel, afterRoot, nil
	}
	wantName, wantRank, perr := api.ParseWallLevel(requestedFloor)
	if perr != nil {
		return "", nowLevel, afterRoot, &Error{
			Code:    "bad_value",
			Kind:    client.KindUsage,
			Message: fmt.Sprintf("--floor: %v", perr),
			Try:     Try{Text: "Pass none, process, gvisor or microvm."},
		}
	}
	if wantRank > bestRank {
		return "", nowLevel, afterRoot, &Error{
			Code:    "wall_floor",
			Kind:    client.KindRefused,
			Message: fmt.Sprintf("%s can run up to %s, so --floor cannot be %s", hostName, bestName, wantName),
			Try:     Try{Text: fmt.Sprintf("Pass --floor %s, or omit --floor to pin %s.", bestName, bestName)},
		}
	}
	return wantName, nowLevel, afterRoot, nil
}

func (e *Engine) runAddTestBoot(
	ctx context.Context,
	conn *client.Conn,
	h *client.Host,
	capProbe api.CapProbe,
	manifest api.RuntimeManifest,
	arch, targetLevel, nowLevel, afterRoot string,
	probeStale bool,
	out AddHostPrepareResult,
	prepareFn func(ctx context.Context, conn *client.Conn, a api.PrepareArgs) (api.PrepareResult, error),
	obs Observer,
) AddHostPrepareResult {
	rtLabel := latestRuntimeLabel(capProbe, manifest)
	hostArch := firstNonEmpty(capProbe.Arch, arch)
	out.Arch = hostArch
	if targetLevel == api.LevelNone || !conn.HasFeature(api.FeaturePrepare) {
		lvl := targetLevel
		if targetLevel == api.LevelNone {
			lvl = nowLevel
		}
		out.Floor = targetLevel
		if !probeStale {
			h.Prepared = &client.HostPrepared{
				Level:          lvl,
				LevelAfterRoot: afterRoot,
				Runtime:        rtLabel,
				Arch:           hostArch,
				MemTotal:       capProbe.MemTotal,
				PreparedAt:     e.clock().UTC(),
			}
		} else {
			h.Prepared = nil
		}
		return out
	}

	if prepareFn == nil {
		prepareFn = func(ctx context.Context, conn *client.Conn, a api.PrepareArgs) (api.PrepareResult, error) {
			return conn.Prepare(ctx, a)
		}
	}
	pctx, pcancel := context.WithTimeout(ctx, 90*time.Second)
	prepRes, perr := prepareFn(pctx, conn, api.PrepareArgs{Level: targetLevel})
	pcancel()
	if perr != nil {
		obs.Step(Step{
			ID:     "host.test_boot",
			State:  StepFailed,
			Detail: map[string]any{"level": targetLevel, "err": perr},
		})
		// A failed test boot pins no floor; the host is still saved (spec 14.3).
		h.WallFloor = ""
		h.Prepared = nil
		out.BootFailed = true
		out.Floor = ""
		return out
	}
	prepRes = client.CleanPrepareResult(prepRes)
	obs.Step(Step{
		ID:    "host.test_boot",
		State: StepDone,
		Detail: map[string]any{
			"level":   targetLevel,
			"boot_ms": prepRes.BootMS,
		},
	})
	memTotal := capProbe.MemTotal
	if prepRes.MemTotal > 0 {
		memTotal = prepRes.MemTotal
	}
	out.Floor = targetLevel
	h.Prepared = &client.HostPrepared{
		Level:          targetLevel,
		LevelAfterRoot: afterRoot,
		Runtime:        firstNonEmpty(prepRes.Runtime, rtLabel),
		Arch:           firstNonEmpty(prepRes.Arch, hostArch),
		MemTotal:       memTotal,
		PreparedAt:     e.clock().UTC(),
	}
	return out
}

func latestRuntimeLabel(p api.CapProbe, manifest api.RuntimeManifest) string {
	if len(p.Runtimes) > 0 {
		return p.Runtimes[len(p.Runtimes)-1]
	}
	return strings.TrimSpace(manifest.Runtime)
}
