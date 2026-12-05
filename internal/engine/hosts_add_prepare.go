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
	targetLevel, nowLevel, _, err := resolveAddWallFloor(h.Name, requestedFloor, capProbe, installedRT, plan)
	if err != nil {
		return out, err
	}
	out.Level = nowLevel
	h.WallFloor = targetLevel
	return e.runAddTestBoot(ctx, addTestBootArgs{
		transport:      s,
		conn:           conn,
		host:           h,
		capProbe:       capProbe,
		rtStatus:       installedRT,
		plan:           plan,
		rootOpts:       rootOpts,
		manifest:       manifest,
		arch:           arch,
		requestedFloor: requestedFloor,
		targetLevel:    targetLevel,
		probeStale:     probeRefreshErr != nil,
		req:            req,
		rpcTimeout:     rpcTimeout,
		out:            out,
	}, obs)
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
	nowLevel, afterRoot = ResolveSandboxLevels(capProbe, rtStatus, plan)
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

type addTestBootArgs struct {
	transport      client.Transport
	conn           **client.Conn
	host           *client.Host
	capProbe       api.CapProbe
	rtStatus       api.RuntimeStatus
	plan           client.RootStepPlan
	rootOpts       client.RootStepOptions
	manifest       api.RuntimeManifest
	arch           string
	requestedFloor string
	targetLevel    string
	probeStale     bool
	req            AddHostRequest
	rpcTimeout     time.Duration
	out            AddHostPrepareResult
}

func runSingleTestBoot(ctx context.Context, conn *client.Conn, level string, prepareFn func(ctx context.Context, conn *client.Conn, a api.PrepareArgs) (api.PrepareResult, error)) (api.PrepareResult, error) {
	pctx, pcancel := context.WithTimeout(ctx, 90*time.Second)
	defer pcancel()
	return prepareFn(pctx, conn, api.PrepareArgs{Level: level})
}

func (e *Engine) runAddTestBoot(ctx context.Context, a addTestBootArgs, obs Observer) (AddHostPrepareResult, error) {
	in := SandboxPrepareInput{
		Probe:          a.capProbe,
		RuntimeStatus:  a.rtStatus,
		RuntimeLabel:   strings.TrimSpace(a.manifest.Runtime),
		Arch:           a.arch,
		RootPlan:       a.plan,
		RequestedFloor: a.targetLevel,
		ProbeStale:     a.probeStale,
		PrepareFeature: (*a.conn).HasFeature(api.FeaturePrepare),
		PreparedAt:     e.clock().UTC(),
	}
	dec := DecideSandboxPrepare(in)
	a.out.Arch = dec.Arch
	if !dec.NeedBoot {
		a.out.Floor = dec.WallFloor
		a.host.Prepared = dec.Prepared
		return a.out, nil
	}

	prepareFn := a.req.PrepareSandbox
	if prepareFn == nil {
		prepareFn = func(ctx context.Context, conn *client.Conn, args api.PrepareArgs) (api.PrepareResult, error) {
			return conn.Prepare(ctx, args)
		}
	}
	prepRes, perr := runSingleTestBoot(ctx, *a.conn, dec.Target, prepareFn)
	in.PreparedAt = e.clock().UTC()
	if perr != nil {
		obs.Step(Step{
			ID:     "host.test_boot",
			State:  StepFailed,
			Detail: map[string]any{"level": dec.Target, "err": perr},
		})
		// When the caller did not pin an explicit --floor, try weaker walled
		// levels (never none) and offer the root step that unlocks the next
		// level (such as runsc-apparmor for gvisor) before giving up.
		if a.requestedFloor == "" && api.WallLevelRank(dec.Target) > api.WallLevelRank(api.LevelProcess) {
			return e.runAddTestBootFallback(ctx, a, dec.Target, prepareFn, obs)
		}
		in.BootErr = perr
		dec = DecideSandboxPrepare(in)
		// A failed test boot pins no floor; the host is still saved (spec 14.3).
		a.host.WallFloor = dec.WallFloor
		a.host.Prepared = dec.Prepared
		a.out.BootFailed = dec.BootFailed
		a.out.Floor = dec.WallFloor
		return a.out, nil
	}
	prepRes = client.CleanPrepareResult(prepRes)
	obs.Step(Step{
		ID:    "host.test_boot",
		State: StepDone,
		Detail: map[string]any{
			"level":   dec.Target,
			"boot_ms": prepRes.BootMS,
		},
	})
	in.BootResult = &prepRes
	dec = DecideSandboxPrepare(in)
	a.out.Floor = dec.WallFloor
	a.host.Prepared = dec.Prepared
	return a.out, nil
}

func (e *Engine) runAddTestBootFallback(
	ctx context.Context,
	a addTestBootArgs,
	failedLevel string,
	prepareFn func(ctx context.Context, conn *client.Conn, a api.PrepareArgs) (api.PrepareResult, error),
	obs Observer,
) (AddHostPrepareResult, error) {
	if a.out.RootStep == "" && a.req.RootStepMode != "skip" {
		if fbPlan, ok := FallbackRootStepPlan(a.capProbe, a.rtStatus, a.plan, failedLevel); ok {
			applied, rootMode, rootScript, rerr := e.handleAddRootStep(ctx, a.transport, a.conn, a.host, a.capProbe, fbPlan, a.req, obs)
			if rerr != nil {
				return a.out, rerr
			}
			a.out.RootStep = rootMode
			a.out.RootStepScript = rootScript
			if applied && !fbPlan.NeedsReboot {
				a.capProbe, a.plan, _ = refreshProbeAfterRootStep(ctx, *a.conn, a.host.Name, a.capProbe, a.rtStatus, fbPlan, a.rootOpts, a.rpcTimeout, obs)
				a.out.MemForSessions = a.capProbe.MemForSessions
			}
		}
	}
	shared := client.IsSharedHost(*a.host)
	for _, lvl := range api.ReadyWalledLevelsBelow(a.capProbe, a.rtStatus, failedLevel) {
		if shared && api.WallLevelRank(lvl) < api.WallLevelRank(api.LevelGVisor) {
			continue
		}
		prepRes, perr := runSingleTestBoot(ctx, *a.conn, lvl, prepareFn)
		if perr != nil {
			obs.Step(Step{
				ID:     "host.test_boot",
				State:  StepFailed,
				Detail: map[string]any{"level": lvl, "err": perr},
			})
			continue
		}
		prepRes = client.CleanPrepareResult(prepRes)
		obs.Step(Step{
			ID:    "host.test_boot",
			State: StepDone,
			Detail: map[string]any{
				"level":   lvl,
				"boot_ms": prepRes.BootMS,
			},
		})
		afterRoot := fallbackAfterRootLevel(lvl, a.plan)
		a.host.WallFloor = lvl
		a.host.Prepared = BuildHostPreparedRecord(lvl, afterRoot, a.capProbe, strings.TrimSpace(a.manifest.Runtime), a.arch, &prepRes, e.clock().UTC())
		a.out.Level = lvl
		a.out.Floor = lvl
		a.out.BootFailed = false
		a.out.Arch = firstNonEmpty(a.host.Prepared.Arch, a.out.Arch)
		return a.out, nil
	}
	a.host.WallFloor = ""
	a.host.Prepared = nil
	a.out.BootFailed = true
	a.out.Floor = ""
	return a.out, nil
}
