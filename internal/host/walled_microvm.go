package host

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
	"github.com/iamlakshya/simstim/internal/wall/process"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// probeMicroVMWall selects the best ready microvm driver for this host:
// nitro wins over chv and firecracker when it passes (first-level EC2 guest),
// chv wins over firecracker when both pass (for example on Linux 6.18), and
// firecracker serves Linux 5.10 and 6.1 (isolation spec 5.1, 21.5).
// Tests replace it.
var probeMicroVMWall = func(ctx context.Context, hostName string) (driver, ver, reason, fix string, ok bool) {
	nitroP := nitro.Driver{}.Probe(ctx)
	if nitroP.OK {
		return nitro.DriverName, nitroP.Version, "", "", true
	}
	chvP := chv.Driver{}.Probe(ctx)
	if chvP.OK {
		return chv.DriverName, chvP.Version, "", "", true
	}
	fcP := firecracker.Driver{}.Probe(ctx)
	return chooseMicroVMDrivers(nitroP, chvP, fcP, hostName)
}

// chooseMicroVMFromProbes implements spec 21.5 driver selection and error
// reporting given probes from Cloud Hypervisor and Firecracker.
func chooseMicroVMFromProbes(chvP, fcP wall.Probe, hostName string) (driver, ver, reason, fix string, ok bool) {
	return chooseMicroVMDrivers(wall.Probe{}, chvP, fcP, hostName)
}

// chooseMicroVMDrivers selects nitro > chv > firecracker (spec 5.1, 21.5).
func chooseMicroVMDrivers(nitroP, chvP, fcP wall.Probe, hostName string) (driver, ver, reason, fix string, ok bool) {
	if nitroP.OK {
		return nitro.DriverName, nitroP.Version, "", "", true
	}
	if chvP.OK {
		return chv.DriverName, chvP.Version, "", "", true
	}
	if fcP.OK {
		return firecracker.DriverName, fcP.Version, "", "", true
	}
	if nitroP.Facts["nitro_present"] == "true" && chvP.Facts["kvm"] != "present" {
		return "", "", nitroP.Reason, nitroP.Fix, false
	}
	rel := strings.TrimSpace(chvP.Facts["kernel"])
	if rel == "" {
		rel = strings.TrimSpace(fcP.Facts["kernel"])
	}
	maj, minVal, hasKern := api.ParseKernelMajorMinor(rel)
	chvKernOK := !hasKern || wallpins.CHVHostKernelSupported(maj, minVal)
	fcKernOK := hasKern && wallpins.FirecrackerHostKernelSupported(maj, minVal)
	if hasKern && !chvKernOK && !fcKernOK {
		label := strings.TrimSpace(hostName)
		if label == "" {
			label = "this host"
		}
		showTarget := safeHintHost(hostName)
		return "", "",
			fmt.Sprintf("%s runs Linux %d.%d, and neither Cloud Hypervisor (%s or later) nor Firecracker (%s) supports it", label, maj, minVal, wallpins.CHVMinHostKernel().String(), wallpins.FirecrackerHostKernelsDisplay()),
			fmt.Sprintf("%s host show %s (shows what this host can run)", brand.Name, showTarget),
			false
	}
	if !chvKernOK && fcKernOK {
		return "", "", fcP.Reason, fcP.Fix, false
	}
	return "", "", chvP.Reason, chvP.Fix, false
}

func safeHintHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s[0] == '-' || strings.EqualFold(s, "auto") {
		return "<host>"
	}
	for i := range len(s) {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return "<host>"
		}
	}
	return api.ShellQuote(s)
}

// isMicroVMDriver reports whether driver is a microvm driver (nitro, chv or firecracker).
func isMicroVMDriver(driver string) bool {
	return driver == nitro.DriverName || driver == chv.DriverName || driver == firecracker.DriverName
}

// isMicroVM reports whether m uses a microvm driver (nitro, chv or firecracker).
func isMicroVM(m *Manifest) bool {
	return m != nil && m.Wall != nil && isMicroVMDriver(m.Wall.Driver)
}

// waitStartTimeout returns how long New or startAgain waits for the agent to
// report started after the supervisor socket opens. Microvm cold boots and
// first-boot guest-side repository seeding take longer than plain process
// starts (spec 20.3: 60s boot timeout).
const walledWaitStartTimeout = 25 * time.Second

func waitStartTimeout(m *Manifest) time.Duration {
	if m != nil && HasGuestSeedStage(m.ID) {
		return 2 * time.Minute
	}
	if isMicroVM(m) {
		return microvm.DefaultBootTimeout
	}
	if isWalled(m) {
		return walledWaitStartTimeout
	}
	return 10 * time.Second
}

func newMicroVMWalled(ctx context.Context, a NewArgs) (_ *SessionInfo, err error) {
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	driver, vmmVer, reason, fix, ok := probeMicroVMWall(pctx, a.HostName)
	cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !ok {
		if fix == "" {
			fix = brand.Name + " host show <host>"
		}
		return nil, UserError("wall_unavailable", reason, fix)
	}
	if driver == "" {
		driver = chv.DriverName
	}
	if err := checkNewSessionArgs(a); err != nil {
		return nil, err
	}
	runtimeAssets, err := validateRuntimeAssets(a.RuntimeAssets)
	if err != nil {
		return nil, err
	}
	if a.DiskMax > 0 && a.DiskMax < microvm.MinSessionDiskBytes {
		return nil, UserError("bad_disk_max",
			fmt.Sprintf("microvm session disk cap %d bytes is below the 16 MiB minimum", a.DiskMax),
			"Set disk_max to 16M or higher.")
	}
	ws, err := checkWalledSettings(a)
	if err != nil {
		return nil, err
	}
	cacheDirs, err := resolveWalledCaches(a.KeepCaches, a.Caches)
	if err != nil {
		return nil, err
	}
	keepFiles, err := validateKeepFiles(a.Keep)
	if err != nil {
		return nil, err
	}
	guestHome, wsGuest, guestCwd, err := resolveMicroVMMirrorPaths(a)
	if err != nil {
		return nil, err
	}
	sessSetup, err := resolveProvidedWalledSetupHooks(a, wsGuest)
	if err != nil {
		return nil, err
	}

	argv, kind, agent, known, err := pickAgent(a)
	if err != nil {
		return nil, err
	}
	secrets, err := checkSecrets(a.Secrets)
	if err != nil {
		return nil, err
	}
	name := microVMSessionName(a.Name, a.Cwd, a.WorkspaceGuest, kind)
	rpol, err := resolveWalledPolicy(a, name, kind, ws)
	if err != nil {
		return nil, err
	}
	boundSecrets, exposedSecrets, sshKeys, err := resolveProcessSecrets(agent, known, secrets, a.SecretBinds, a.ExposedSecrets, rpol.classifierKey, a.SSHKeys...)
	if err != nil {
		return nil, err
	}
	subscriptionAuth := detectSubscriptionAuth(agent, known, boundSecrets, exposedSecrets)

	imgRec, err := resolveMicroVMImagePinned(a.Image, a.ImageDigest, a.ImageRootHash)
	if err != nil {
		return nil, err
	}
	runtimeLabel, runtimeFiles, err := resolveMicroVMRuntime(driver)
	if err != nil {
		return nil, err
	}

	id := unusedID()
	inline := a.Inline && known && len(a.Argv) == 0 && agent.Inline.Has()
	hookBin := filepath.Join("/run", brand.Name, "tools", "init")
	argv, hooks, sessionUUID := processAgentArgv(argv, a, agent, known, inline, hookBin)

	needAgent := ""
	if len(a.Argv) == 0 && known && !agent.IsShell {
		needAgent = agent.Kind
	}
	agentsDigest, err := resolveMicroVMAgentsDigest(ctx, needAgent)
	if err != nil {
		return nil, err
	}
	if needAgent != "" && agent.Release != nil {
		argv[0] = "/opt/agents/bin/" + agent.Release.BinaryName(argv[0])
	}
	extraPathDirs := []string{"/opt/agents/bin"}
	env, term := processWalledEnv(a, id, guestHome, extraPathDirs, agent, inline) //nolint:contextcheck // terminfo lookup uses bounded internal timeout
	env = applyUserAndIdentityEnvWithBrowser(env, a.Env, id, a.HostName, kind, name, process.GuestRunDir()+"/browser")

	systemMode, sudo, docker, cpAsked := resolveMicroVMSandboxOptions(rpol.policy, a)
	ownAccount := SeparateAccountsActive()
	cpKeep, cpOff, err := resolveMicroVMCheckpoints(id, cpAsked, ownAccount)
	if err != nil {
		return nil, err
	}
	m := buildWalledManifest(walledManifestSpec{
		args:             a,
		id:               id,
		name:             name,
		kind:             kind,
		argv:             argv,
		guestCwd:         guestCwd,
		env:              env,
		term:             term,
		imgRec:           imgRec,
		rpol:             rpol,
		ws:               ws,
		level:            api.LevelMicroVM,
		driver:           driver,
		version:          vmmVer,
		wsGuest:          wsGuest,
		guestHome:        guestHome,
		stateDirs:        allAgentStateDirs(),
		cacheDirs:        cacheDirs,
		keepFiles:        keepFiles,
		boundSecrets:     boundSecrets,
		exposedSecrets:   exposedSecrets,
		sshKeys:          sshKeys,
		subscriptionAuth: subscriptionAuth,
		repoName:         strings.TrimSpace(a.Repo),
		secrets:          secrets,
	})
	m.Agents = agentsDigest
	m.Wall.IdleKeepMemory = rpol.idleKeepMemory
	m.Wall.Runtime = runtimeLabel
	m.Wall.RuntimeFiles = runtimeFiles
	m.Wall.RuntimeAssets = runtimeAssets
	m.Wall.System = systemMode
	m.Wall.Sudo = sudo
	m.Wall.Docker = docker
	m.Wall.Checkpoints = &cpKeep
	m.Wall.CheckpointsOff = cpOff
	m.Wall.OwnAccount = ownAccount
	applyWalledSetupHooks(m, sessSetup)
	fillAgentManifest(m, a.Argv, argv, a.InitialArgv, agent, known, inline, hooks, sessionUUID)
	if a.DeferStart {
		return saveDeferredSessionWithNeed(m, a.Need) //nolint:contextcheck // admission lock uses bounded internal timeout
	}
	return startSessionWithNeed(m, a.Secrets, a.Need) //nolint:contextcheck // session lock and admission use bounded internal timeouts
}

func resolveMicroVMSandboxOptions(pol *api.Policy, a NewArgs) (systemMode string, sudo, docker bool, cpAsked *int) {
	systemMode = "reset"
	sudo, docker, cpAsked = a.Sudo, a.Docker, a.Checkpoints
	if pol == nil {
		if a.KeepSystem {
			systemMode = "keep"
		}
		return systemMode, sudo, docker, cpAsked
	}
	if strings.EqualFold(pol.Sandbox.System, "keep") {
		systemMode = "keep"
	}
	if pol.Sandbox.Sudo != nil {
		sudo = *pol.Sandbox.Sudo
	}
	if pol.Sandbox.Docker != nil {
		docker = *pol.Sandbox.Docker
	}
	if pol.Sandbox.Checkpoints != nil {
		cpAsked = pol.Sandbox.Checkpoints
	}
	return systemMode, sudo, docker, cpAsked
}

func resolveMicroVMCheckpoints(id string, asked *int, ownAccount bool) (int, string, error) {
	keep := api.DefaultCheckpoints
	if asked != nil {
		if err := api.CheckCheckpoints(*asked); err != nil {
			return 0, "", UserError("bad_value", "sandbox.checkpoints: "+err.Error(), "Set sandbox.checkpoints to 0 (off) or a positive whole number such as 10.")
		}
		keep = *asked
	}
	if keep == 0 {
		return 0, "turned off", nil
	}
	probeDir := paths.SessionDir(id)
	if ownAccount {
		probeDir = slotVMsDirFunc()
	}
	if ok, fsName := checkpointProbeReflink(existingAncestor(probeDir)); !ok {
		return keep, CheckpointsOffReason(fsName), nil
	}
	return keep, "", nil
}

func resolveWalledCaches(keep *bool, extra []string) ([]string, error) {
	keepCaches := true
	if keep != nil {
		keepCaches = *keep
	}
	cacheDirs, err := sandbox.ResolveCaches(keepCaches, extra)
	if err != nil {
		msg, hint := splitTryHint(err, "Check sandbox.caches in config.toml or hosts.toml.")
		return nil, UserError("cache_path_invalid", msg, hint)
	}
	return cacheDirs, nil
}

func microVMSessionName(rawName, rawCwd, rawWorkspaceGuest, kind string) string {
	name := strings.TrimSpace(rawName)
	if name != "" {
		return name
	}
	raw := strings.TrimSpace(rawCwd)
	expand := true
	if raw == "" {
		raw = strings.TrimSpace(rawWorkspaceGuest)
		expand = false
	}
	if raw != "" && raw != "~" && raw != "/" {
		if expand {
			raw = expandHome(raw)
		}
		if cand := folderName(raw); cand != "" && cand != "." && cand != "/" {
			return cand
		}
	}
	return kind
}

// resolveMicroVMAgentsDigest builds or reuses the host's read-only agents disk
// strictly from verified pinned agent releases in the host artefact cache
// (decision 0061). When agentKind is non-empty, that agent is downloaded and
// verified if not yet cached and errors fail closed. When agentKind is empty
// (shell or custom command), any already-cached pinned agents are attached
// without forcing a network download. Tests replace it to stay hermetic.
var resolveMicroVMAgentsDigest = defaultResolveMicroVMAgentsDigest

func defaultResolveMicroVMAgentsDigest(ctx context.Context, agentKind string) (string, error) {
	if agentKind != "" {
		actx, acancel := context.WithTimeout(ctx, pinnedAgentFetchTimeout)
		defer acancel()
		rec, _, err := EnsureAgentsDiskFor(actx, agentKind)
		if err != nil {
			return "", err
		}
		return rec.Digest, nil
	}
	actx, acancel := context.WithTimeout(ctx, 30*time.Second)
	defer acancel()
	sources, err := PinnedAgentSources(actx, runtime.GOARCH)
	if err != nil {
		return "", err
	}
	if len(sources) == 0 {
		// Never fall back to LatestAgentsDisk(): an upgraded host may still carry
		// a legacy pre-0061 host-installed disk in images/agents/latest.json.
		return "", nil
	}
	rec, _, err := ImageStore().EnsureAgentsDisk(actx, sources, hostAgentsDiskOptions())
	if err != nil {
		return "", imageProtoError(err)
	}
	return rec.Digest, nil
}

// validateRuntimeAssets checks the client's runtime pins for a new microvm.
func validateRuntimeAssets(raws []api.RuntimeAsset) ([]api.RuntimeAsset, error) {
	if len(raws) == 0 {
		return nil, nil
	}
	out := make([]api.RuntimeAsset, 0, len(raws))
	for _, raw := range raws {
		it, err := validateRuntimeAsset(raw, false)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, nil
}

// resolveMicroVMMirrorPaths returns the sandbox's HOME, workspace and
// working folder, which a mirrored session (decision 0061) sets to the
// laptop's paths. The workspace defaults to /work.
func resolveMicroVMMirrorPaths(a NewArgs) (guestHome, wsGuest, guestCwd string, err error) {
	guestHome, err = resolveMirrorGuestHome(a.GuestHome)
	if err != nil {
		return "", "", "", err
	}
	wsGuest = "/work"
	if strings.TrimSpace(a.WorkspaceGuest) != "" {
		wsGuest, err = resolveMirrorWorkspaceGuest(a.WorkspaceGuest, guestHome)
		if err != nil {
			return "", "", "", err
		}
	}
	guestCwd, err = resolveMirrorGuestCwd(a.GuestCwd, wsGuest)
	if err != nil {
		return "", "", "", err
	}
	return guestHome, wsGuest, guestCwd, nil
}

// resolveMicroVMRuntime finds the installed runtime for driver and returns
// its label and stored files.
func resolveMicroVMRuntime(driver string) (label string, files []string, err error) {
	if driver == firecracker.DriverName || driver == nitro.DriverName {
		fb, ferr := firecracker.ResolveRuntimeBundle("")
		if ferr != nil {
			return "", nil, UserError("runtime_missing", ferr.Error(), brand.HostBinary+" wall install firecracker")
		}
		return fb.Label, slices.Clone(fb.Files), nil
	}
	cb, cerr := chv.ResolveRuntimeBundle("")
	if cerr != nil {
		return "", nil, UserError("runtime_missing", cerr.Error(), brand.HostBinary+" wall install microvm")
	}
	return cb.Label, slices.Clone(cb.Files), nil
}
