package engine

import (
	"context"
	"fmt"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

const (
	defaultHostAddInitTimeout = 60 * time.Second
	defaultHostAddRPCTimeout  = 30 * time.Second
)

// AddHostRequest configures Engine.AddHost.
type AddHostRequest struct {
	Host client.Host
	Pin  client.PinOptions

	RequestedFloor   string
	ImagesMode       string
	RootStepMode     string
	NitroSlots       int
	SeparateAccounts bool
	NoSandbox        bool
	CommandName      string

	// InstallYes answers yes to installing the helper without asking.
	InstallYes bool
	// Interactive reports whether the caller has an interactive user session.
	Interactive bool
	// LockHeld reports that the caller already holds the per-host lock for
	// Host.Name (such as host create, host add --local, or new --machine).
	LockHeld bool
	// ScriptDir is the folder where `--root-step print` writes the root-step
	// script. Empty falls back to the working directory or temp folder.
	ScriptDir string

	// Optional timeouts and seams (zero/nil uses defaults).
	InitTimeout     time.Duration
	RPCTimeout      time.Duration
	RuntimeManifest func() api.RuntimeManifest
	PrepareSandbox  func(ctx context.Context, conn *client.Conn, a api.PrepareArgs) (api.PrepareResult, error)
}

// AddHostPrepareResult captures the sandbox preparation portion of AddHost.
type AddHostPrepareResult struct {
	Attempted      bool
	Floor          string
	Level          string
	Arch           string
	MemForSessions int64
	BootFailed     bool
	RootStep       string
	RootStepScript string
}

// AddHostResult is the structured result returned by Engine.AddHost.
type AddHostResult struct {
	Host          client.Host
	HostKey       string
	HostKeySource string
	HelperOutcome string
	OS            string
	Arch          string
	Steps         []api.Check
	Agents        []api.AgentCheck
	CleanAgents   []api.AgentCheck
	Prepare       AddHostPrepareResult
}

// ValidateAddHostFlags validates the shared `host add`, `host prepare` and
// `host create` flag values without touching Cobra or host-side wall packages.
func ValidateAddHostFlags(floor, imagesMode, rootStepMode string, noSandbox, separateAccounts bool, nitroSlots int, nitroSlotsSet bool) (outFloor, outImages, outRootStep string, err error) {
	if floor != "" {
		lvl, _, perr := api.ParseWallLevel(floor)
		if perr != nil {
			return "", "", "", &Error{
				Code:    "bad_value",
				Kind:    client.KindUsage,
				Message: fmt.Sprintf("--floor: %v", perr),
				Try:     Try{Text: "Pass none, process, gvisor or microvm."},
			}
		}
		outFloor = lvl
	}
	if imagesMode != "" {
		parsed, perr := api.ParseImagesFetch(imagesMode)
		if perr != nil {
			return "", "", "", &Error{
				Code:    "bad_value",
				Kind:    client.KindUsage,
				Message: fmt.Sprintf("--images: %v", perr),
				Try:     Try{Text: "Pass auto, host or laptop."},
			}
		}
		outImages = parsed
	}
	if outRootStep, err = ParseAddRootStepFlag(rootStepMode); err != nil {
		return "", "", "", err
	}
	if nitroSlotsSet && nitroSlots <= 0 {
		return "", "", "", &Error{
			Code:    "bad_value",
			Kind:    client.KindUsage,
			Message: fmt.Sprintf("--nitro-slots must be a whole number above 0, not %d", nitroSlots),
			Try:     Try{Text: "Pass a positive whole number such as --nitro-slots 16."},
		}
	}
	if noSandbox && (outFloor != "" || outRootStep != "" || nitroSlotsSet || separateAccounts) {
		return "", "", "", &Error{
			Code:    "bad_flag",
			Kind:    client.KindUsage,
			Message: "--no-sandbox cannot be combined with --floor, --root-step, --nitro-slots or --separate-accounts",
			Try:     Try{Text: "Drop --no-sandbox, or drop --floor, --root-step, --nitro-slots and --separate-accounts."},
		}
	}
	return outFloor, outImages, outRootStep, nil
}

// PinSourceName maps a client.PinSource to its stable machine-readable label.
func PinSourceName(s client.PinSource) string {
	switch s {
	case client.PinFromKnownHosts:
		return "known_hosts"
	case client.PinFromFlag:
		return "flag"
	case client.PinOnFirstUse:
		return "first_use"
	case client.PinExisting:
		return "existing"
	default:
		return ""
	}
}

// AddHost connects a host, pins its SSH host key, probes it, installs the
// helper (asking obs unless InstallYes is set), runs setup and doctor,
// prepares sandboxes (probe, runtime delivery, optional root step, test boot),
// checks installed agents, and saves the host and baseline under e's Store.
func (e *Engine) AddHost(ctx context.Context, req AddHostRequest, obs Observer) (res AddHostResult, retErr error) {
	obs = SafeObserver(obs)
	cctx := e.clientCtx(ctx)
	h := cloneHost(req.Host)

	prevHost, unlock, err := e.acquireAddHostLock(cctx, h.Name, req.LockHeld)
	if err != nil {
		return AddHostResult{}, err
	}
	defer unlock()

	obs.Step(Step{
		ID:      "host.connect",
		State:   StepRunning,
		Message: fmt.Sprintf("Connecting to %s (%s)…", h.Name, h.Target()),
		Detail:  map[string]any{"host": h.Name, "target": h.Target()},
	})

	start := e.clock()
	pctx, pcancel := context.WithTimeout(cctx, 60*time.Second)
	saved := false
	pin, err := e.pinHostKey(pctx, h, req.Pin)
	if err != nil {
		pcancel()
		return AddHostResult{}, err
	}
	if pin.Source != 0 {
		obs.Step(Step{
			ID:      "host.pin",
			State:   StepDone,
			Message: formatPinStepMessage(pin),
			Detail:  map[string]any{"pin": pin},
		})
	}
	if pin.Created {
		defer func() {
			if !saved {
				retErr = e.cleanupCreatedPinOnFailure(cctx, h.Name, obs, retErr)
			}
		}()
	}

	transport, err := client.HostTransport(pctx, h, req.Interactive)
	if err != nil {
		pcancel()
		return AddHostResult{}, err
	}
	platform, err := client.Probe(pctx, transport)
	pcancel()
	if err != nil {
		return AddHostResult{}, err
	}
	elapsed := e.clock().Sub(start).Round(time.Millisecond)
	obs.Step(Step{
		ID:       "host.probe",
		State:    StepDone,
		Message:  fmt.Sprintf("connected in %s: %s/%s", elapsed, platform.OS, platform.Arch),
		Duration: elapsed,
		Detail:   map[string]any{"os": platform.OS, "arch": platform.Arch},
	})

	baseline, hasBaseline, helperOutcome, err := e.ensureHostHelperForAdd(cctx, transport, h, platform, req.InstallYes, obs)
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
	defer dcancel()
	e.RefreshSSHMaster(dctx, h)
	conn, err := client.Dial(dctx, h, req.Interactive)
	if err != nil {
		return AddHostResult{}, err
	}
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()

	setupRes, err := conn.Setup(dctx)
	if err != nil {
		return AddHostResult{}, err
	}
	cleanSteps := client.CleanChecks(setupRes.Steps)
	obs.Step(Step{
		ID:     "host.setup",
		State:  StepDone,
		Detail: map[string]any{"steps": cleanSteps},
	})

	doc, err := conn.Doctor(dctx)
	if err != nil {
		return AddHostResult{}, err
	}
	dcancel()
	obs.Step(Step{
		ID:      "host.doctor",
		State:   StepDone,
		Message: fmt.Sprintf("%s, %d CPUs, %.1f GiB, %.1f GiB of it for sessions", client.CleanLine(doc.Distro), doc.CPUs, float64(doc.MemTotal)/(1<<30), float64(doc.MemoryMax)/(1<<30)),
		Detail:  map[string]any{"info": doc},
	})

	prepRes, err := e.prepareHostSandboxes(cctx, transport, &conn, &h, platform.OS, platform.Arch, req, rpcTimeout, obs)
	if err != nil {
		return AddHostResult{Host: h, Prepare: prepRes}, err
	}
	prepRes.Arch = firstNonEmpty(prepRes.Arch, platform.Arch, doc.Arch)

	checks := checkAddedHostAgents(cctx, conn, h.Name, rpcTimeout, obs)
	if err := e.saveAddedHostAndBaseline(cctx, prevHost, h, baseline, hasBaseline, obs); err != nil {
		return AddHostResult{Host: h, Prepare: prepRes}, err
	}
	saved = true

	return AddHostResult{
		Host:          h,
		HostKey:       pin.Fingerprint,
		HostKeySource: PinSourceName(pin.Source),
		HelperOutcome: helperOutcome,
		OS:            firstNonEmpty(platform.OS, doc.OS),
		Arch:          prepRes.Arch,
		Steps:         setupRes.Steps,
		Agents:        checks,
		CleanAgents:   client.CleanAgentChecks(checks),
		Prepare:       prepRes,
	}, nil
}

// ProbeHost pins an SSH host's key (when applicable) and probes its OS,
// architecture and helper status under e's Store. Shared by the launcher's
// add-host wizard and Engine.AddHost.
func (e *Engine) ProbeHost(ctx context.Context, h client.Host, pinOpts client.PinOptions) (client.PinResult, client.Platform, error) {
	cctx := e.clientCtx(ctx)
	pin, err := e.pinHostKey(cctx, h, pinOpts)
	if err != nil {
		return client.PinResult{}, client.Platform{}, err
	}
	t, err := client.HostTransport(cctx, h, pinOpts.Interactive)
	if err != nil {
		return pin, client.Platform{}, err
	}
	p, err := client.Probe(cctx, t)
	return pin, p, err
}

// InstallHostHelper installs the embedded host helper binary on h using e's
// Store and wired machine providers. Shared by the launcher wizard.
func (e *Engine) InstallHostHelper(ctx context.Context, h client.Host, p client.Platform) error {
	cctx := e.clientCtx(ctx)
	t, err := client.HostTransport(cctx, h, false)
	if err != nil {
		return err
	}
	return client.Install(cctx, t, p)
}

// RemoveUnsavedPin deletes a host's pin file under e's Store if the host is
// genuinely absent from hosts.toml, so cancelling an add-host wizard leaves no
// stale pin while unreadable or corrupt config never deletes a saved host's pin.
func (e *Engine) RemoveUnsavedPin(ctx context.Context, name string) {
	if name == "" {
		return
	}
	if _, err := e.store.FindHost(name); isHostNotFoundErr(err) {
		_ = e.store.RemovePin(ctx, name)
	}
}

func (e *Engine) pinHostKey(ctx context.Context, h client.Host, opts client.PinOptions) (client.PinResult, error) {
	if e.pinHostFn != nil {
		return e.pinHostFn(ctx, h, opts)
	}
	if h.SSH == "" || (h.Machine != nil && h.Machine.Provider != "lima") {
		return client.PinResult{}, nil
	}
	return client.PinHostKey(ctx, h, opts)
}

func (e *Engine) installHostHelperStep(ctx context.Context, t client.Transport, h client.Host, p client.Platform, installYes bool, obs Observer, baseline *client.HostBaseline, hasBaseline *bool) error {
	helperVer := e.store.HelperVersionContext(ctx)
	if p.DigestMismatch {
		obs.Step(Step{
			ID:      "host.helper.mismatch",
			State:   StepWarn,
			Message: fmt.Sprintf("%s %s on %s does not match this client's digest; reinstalling", brand.HostBinary, helperVer, h.Name),
			Detail:  map[string]any{"host": h.Name, "version": helperVer},
		})
	}
	bin, ok := e.store.HostBinaries().For(p.OS, p.Arch)
	if !ok {
		return &Error{
			Code:    "no_helper",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("no helper for %s/%s in this build", p.OS, p.Arch),
			Try:     Try{Text: "Use a Linux host on amd64 or arm64."},
		}
	}
	obs.Step(Step{
		ID:    "host.helper.explain",
		State: StepRunning,
		Detail: map[string]any{
			"host":       h.Name,
			"version":    helperVer,
			"size_bytes": len(bin),
		},
	})
	if !installYes {
		q := safeHostHintArg(h.Name)
		ans, err := obs.Ask(ctx, Question{
			Prompt: MustPrompt(PromptIDInstallHelper),
			Text:   "Install it?",
			Need:   "a yes to install the helper on " + h.Name,
			Retry:  Try{Action: "host add", Args: []string{q, "--yes"}},
			Detail: map[string]any{
				"host":       h.Name,
				"version":    helperVer,
				"size_bytes": len(bin),
			},
		})
		if err != nil {
			return err
		}
		if !ans.Confirmed {
			return &Error{
				Code:    "cancelled",
				Kind:    client.KindCancelled,
				Message: "cancelled; nothing was installed",
				Try:     Try{Action: "host add", Args: []string{q}},
			}
		}
		if err := ctx.Err(); err != nil {
			return cancelledError(err)
		}
	}
	*baseline, *hasBaseline = captureAddBaselineWithWarn(ctx, t, h.Name, obs)
	ictx, icancel := context.WithTimeout(ctx, 5*time.Minute)
	err := client.Install(ictx, t, p)
	icancel()
	if err != nil {
		return err
	}
	obs.Step(Step{
		ID:      "host.helper.install",
		State:   StepDone,
		Message: fmt.Sprintf("installed %s %s", brand.HostBinary, helperVer),
		Detail:  map[string]any{"host": h.Name, "version": helperVer},
	})
	return nil
}

func (e *Engine) acquireAddHostLock(ctx context.Context, name string, lockHeld bool) (*client.Host, func(), error) {
	unlock := func() {}
	if !lockHeld {
		u, err := e.store.LockHost(ctx, name, "host add")
		if err != nil {
			return nil, nil, FromError(err)
		}
		unlock = u
	}
	var prevHost *client.Host
	existing, err := e.store.FindHost(name)
	switch {
	case err == nil:
		cp := cloneHost(existing)
		prevHost = &cp
	case isHostNotFoundErr(err):
	default:
		unlock()
		return nil, nil, FromError(err)
	}
	return prevHost, unlock, nil
}

func (e *Engine) ensureHostHelperForAdd(ctx context.Context, transport client.Transport, h client.Host, platform client.Platform, installYes bool, obs Observer) (client.HostBaseline, bool, string, error) {
	var baseline client.HostBaseline
	var hasBaseline bool
	if !platform.Installed {
		if err := e.installHostHelperStep(ctx, transport, h, platform, installYes, obs, &baseline, &hasBaseline); err != nil {
			return client.HostBaseline{}, false, "", err
		}
		if platform.DigestMismatch {
			return baseline, hasBaseline, "reinstalled", nil
		}
		return baseline, hasBaseline, "installed", nil
	}
	helperVer := e.store.HelperVersionContext(ctx)
	obs.Step(Step{
		ID:      "host.helper.already",
		State:   StepDone,
		Message: fmt.Sprintf("%s %s is already installed", brand.HostBinary, helperVer),
		Detail:  map[string]any{"host": h.Name, "version": helperVer},
	})
	baseline, hasBaseline = captureAddBaselineWithWarn(ctx, transport, h.Name, obs)
	return baseline, hasBaseline, "unchanged", nil
}

func checkAddedHostAgents(ctx context.Context, conn *client.Conn, hostName string, timeout time.Duration, obs Observer) []api.AgentCheck {
	actx, acancel := context.WithTimeout(ctx, timeout)
	checks, err := conn.AgentChecks(actx)
	acancel()
	if err != nil {
		obs.Step(Step{
			ID:      "host.agents.check",
			State:   StepWarn,
			Message: fmt.Sprintf("Could not check installed agents on %s: %v.", hostName, err),
			Detail:  map[string]any{"host": hostName, "error": err.Error()},
		})
	}
	return checks
}

func (e *Engine) saveAddedHostAndBaseline(ctx context.Context, prevHost *client.Host, h client.Host, baseline client.HostBaseline, hasBaseline bool, obs Observer) error {
	if err := e.store.SaveHostIfUnchanged(ctx, prevHost, h); err != nil {
		return FromError(err)
	}
	if hasBaseline {
		if berr := e.store.SaveBaseline(h.Name, baseline); berr != nil {
			obs.Step(Step{
				ID:      "host.baseline.save",
				State:   StepWarn,
				Message: fmt.Sprintf("Could not save home baseline for %s: %v.", h.Name, berr),
				Detail:  map[string]any{"host": h.Name, "error": berr.Error()},
			})
		}
	}
	obs.Step(Step{
		ID:      "host.save",
		State:   StepDone,
		Message: "saved the host " + h.Name,
		Detail:  map[string]any{"host": h.Name},
	})
	return nil
}
