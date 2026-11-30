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
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
	"github.com/iamlakshya/simstim/internal/wall/process"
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
	chvKernOK := !hasKern || maj > 6 || (maj == 6 && minVal >= 8)
	fcKernOK := hasKern && firecracker.IsSupportedHostKernel(rel)
	if hasKern && !chvKernOK && !fcKernOK {
		label := strings.TrimSpace(hostName)
		if label == "" {
			label = "this host"
		}
		showTarget := strings.TrimSpace(hostName)
		if showTarget == "" {
			showTarget = "<host>"
		}
		return "", "",
			fmt.Sprintf("%s runs Linux %d.%d, and neither Cloud Hypervisor (6.8 or later) nor Firecracker (5.10, 6.1 or 6.18) supports it", label, maj, minVal),
			fmt.Sprintf("%s host show %s (shows what this host can run)", brand.Name, showTarget),
			false
	}
	if !chvKernOK && fcKernOK {
		return "", "", fcP.Reason, fcP.Fix, false
	}
	return "", "", chvP.Reason, chvP.Fix, false
}

// isMicroVM reports whether m uses a microvm driver (nitro, chv or firecracker).
func isMicroVM(m *Manifest) bool {
	return m != nil && m.Wall != nil && (m.Wall.Driver == nitro.DriverName || m.Wall.Driver == chv.DriverName || m.Wall.Driver == firecracker.DriverName)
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
		return chv.DefaultBootTimeout
	}
	if isWalled(m) {
		return walledWaitStartTimeout
	}
	return 10 * time.Second
}

func newMicroVMWalled(a NewArgs) (_ *SessionInfo, err error) {
	pctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	driver, vmmVer, reason, fix, ok := probeMicroVMWall(pctx, a.HostName)
	cancel()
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
	if a.DiskMax > 0 && a.DiskMax < chv.MinSessionDiskBytes {
		return nil, UserError("bad_disk_max",
			fmt.Sprintf("microvm session disk cap %d bytes is below the 16 MiB minimum", a.DiskMax),
			"Set disk_max to 16M or higher.")
	}
	ws, err := checkWalledSettings(a)
	if err != nil {
		return nil, err
	}
	cacheDirs, err := resolveMicroVMCaches(a.KeepCaches, a.Caches)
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
	boundSecrets, exposedSecrets, sshKeys, err := resolveProcessSecrets(agent, known, secrets, a.SecretBinds, a.ExposedSecrets, ws.classifierKey(), a.SSHKeys...)
	if err != nil {
		return nil, err
	}
	subscriptionAuth := detectSubscriptionAuth(agent, known, boundSecrets, exposedSecrets)

	imgRec, err := resolveMicroVMImage(a.Image)
	if err != nil {
		return nil, err
	}
	runtimeLabel, runtimeFiles, err := resolveMicroVMRuntime(driver)
	if err != nil {
		return nil, err
	}

	id := NewID()
	inline := a.Inline && known && len(a.Argv) == 0 && agent.Inline.Has()
	hookBin := filepath.Join("/run", brand.Name, "tools", "init")
	replaceGuestShell(argv)
	argv, hooks, sessionUUID := processAgentArgv(argv, a, agent, known, inline, hookBin)

	nameCwd := a.Cwd
	if strings.TrimSpace(nameCwd) == "" {
		nameCwd = a.WorkspaceGuest
	}
	name := microVMSessionName(a.Name, nameCwd, kind)
	needAgent := ""
	if len(a.Argv) == 0 && known && kind != "shell" {
		needAgent = agent.Kind
	}
	agentsDigest, err := resolveMicroVMAgentsDigest(needAgent)
	if err != nil {
		return nil, err
	}
	if needAgent != "" && agent.Release != nil {
		argv[0] = "/opt/agents/bin/" + agent.Release.BinaryName(argv[0])
	}
	systemMode := "reset"
	if a.KeepSystem {
		systemMode = "keep"
	}

	extraPathDirs := []string{"/opt/agents/bin"}
	env, term := processWalledEnv(a, id, guestHome, extraPathDirs, agent, inline)
	env = applyUserAndIdentityEnvWithBrowser(env, a.Env, id, a.HostName, kind, name, process.GuestRunDir()+"/browser")

	rpol, err := resolveWalledPolicy(a, name, kind, ws)
	if err != nil {
		return nil, err
	}
	preset := rpol.preset
	cpKeep, cpOff, err := resolveMicroVMCheckpoints(id, a.Checkpoints)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	m := &Manifest{
		Schema: 1, ID: id, Name: name, CreatedAt: now, HostVersion: version.Version,
		Agent:        AgentInfo{Kind: kind, Argv: argv},
		Cwd:          guestCwd,
		Env:          env,
		Term:         TermInfo{Term: term, Cols: a.Cols, Rows: a.Rows},
		Limits:       resolveSessionLimits(a.MemoryMax, a.CPUs, a.DiskMax, kind, true),
		Run:          Runtime{Socket: paths.Socket(id), BootID: BootID()},
		Status:       Status{State: StateStarting, Since: now},
		Restart:      Restart{Policy: "resume", MaxAttempts: 3},
		Task:         strings.TrimSpace(a.Task),
		Layers:       rpol.layers,
		Policy:       rpol.policy,
		RepoSections: slices.Clone(a.RepoSections),
		Image: &ManifestImage{
			Ref:            imgRec.Ref,
			Digest:         imgRec.Digest,
			PlatformDigest: imgRec.PlatformDigest,
			RootHash:       imgRec.RootHash,
		},
		Agents: agentsDigest,
		Wall: &WallRecord{
			Level:            api.LevelMicroVM,
			Driver:           driver,
			Version:          vmmVer,
			Floor:            a.WallFloor,
			DowngradedFrom:   a.DowngradedFrom,
			Preset:           preset,
			WorkspaceGuest:   wsGuest,
			GuestHome:        storedGuestHome(a.GuestHome, guestHome),
			GitUserName:      api.CleanGitIdentityValue(a.GitUserName),
			GitUserEmail:     api.CleanGitIdentityValue(a.GitUserEmail),
			StateDirs:        slices.Clone(agent.StateDirs),
			CacheDirs:        cacheDirs,
			At:               now,
			PolicyTOML:       rpol.policyTOML,
			PackageManagers:  rpol.pkgLevel,
			MinReleaseAge:    rpol.minAge,
			ModelBudget:      rpol.modelBudget,
			UploadBudget:     rpol.uploadBudget,
			SandboxEnv:       filterSandboxEnv(a.Env, a.SandboxEnv),
			BoundSecrets:     boundSecrets,
			ExposedSecrets:   exposedSecrets,
			SSHKeys:          sshKeys,
			SubscriptionAuth: subscriptionAuth,
			IdleStop:         ws.idleStop,
			Runtime:          runtimeLabel,
			RuntimeFiles:     runtimeFiles,
			RuntimeAssets:    runtimeAssets,
			System:           systemMode,
			Sudo:             a.Sudo,
			Docker:           a.Docker,
			ImageRef:         a.Image,
			NetworkLAN:       rpol.lan,
			Decoys:           rpol.decoys,
			Unknown:          rpol.unknown,
			Hold:             rpol.hold,
			AskOpen:          rpol.askOpen,
			Profile:          strings.TrimSpace(a.Profile),
			Repo:             strings.TrimSpace(a.Repo),
			Checkpoints:      &cpKeep,
			CheckpointsOff:   cpOff,
			ClassifierKey:    rpol.classifierKey,
		},
		HostName:         a.HostName,
		SandboxName:      name,
		CopyIn:           a.CopyIn,
		RemoveOnExit:     a.RemoveOnExit,
		RemoveWaitAttach: a.RemoveWaitAttach,
		PlacedBy:         strings.TrimSpace(a.PlacedBy),
		PlaceReason:      strings.TrimSpace(a.PlaceReason),
	}
	if a.MaxRunSeconds > 0 {
		m.Limits.MaxRunSeconds = a.MaxRunSeconds
	}
	if rpol.modelBudget > 0 {
		m.Usage = &api.SessionUsage{Budget: rpol.modelBudget}
	}
	m.Secrets = secrets
	applyWalledSetupHooks(m, sessSetup)
	fillAgentManifest(m, a.Argv, argv, agent, known, inline, hooks, sessionUUID)
	if a.DeferStart {
		return saveDeferredSessionWithNeed(m, a.Need)
	}
	return startSessionWithNeed(m, a.Secrets, a.Need)
}

func resolveMicroVMCheckpoints(id string, asked *int) (int, string, error) {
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
	if ok, fsName := checkpointProbeReflink(existingAncestor(paths.SessionDir(id))); !ok {
		return keep, CheckpointsOffReason(fsName), nil
	}
	return keep, "", nil
}

func resolveMicroVMCaches(keep *bool, extra []string) ([]string, error) {
	keepCaches := true
	if keep != nil {
		keepCaches = *keep
	}
	cacheDirs, err := sandbox.ResolveCaches(keepCaches, extra)
	if err != nil {
		msg, hint := err.Error(), "Check sandbox.caches in config.toml or hosts.toml."
		if before, after, hasTry := strings.Cut(msg, ". Try: "); hasTry {
			msg, hint = before, after
		}
		return nil, UserError("cache_path_invalid", msg, hint)
	}
	return cacheDirs, nil
}

// replaceGuestShell substitutes /bin/sh for "$SHELL" inside microvms so the
// host's login shell (for example /usr/bin/zsh) is not requested inside the
// guest rootfs.
func replaceGuestShell(argv []string) {
	for i := range argv {
		if argv[i] == "$SHELL" {
			argv[i] = "/bin/sh"
		}
	}
}

func microVMSessionName(rawName, rawCwd, kind string) string {
	name := strings.TrimSpace(rawName)
	if name != "" {
		return name
	}
	if raw := strings.TrimSpace(rawCwd); raw != "" && raw != "~" && raw != "/" {
		name = filepath.Base(expandHome(raw))
	}
	if name == "" || name == "." || name == "/" {
		return kind
	}
	return name
}

// resolveMicroVMAgentsDigest builds or reuses the host's read-only agents disk
// strictly from verified pinned agent releases in the host artefact cache
// (decision 0061). When agentKind is non-empty, that agent is downloaded and
// verified if not yet cached and errors fail closed. When agentKind is empty
// (shell or custom command), any already-cached pinned agents are attached
// without forcing a network download. Tests replace it to stay hermetic.
var resolveMicroVMAgentsDigest = defaultResolveMicroVMAgentsDigest

func defaultResolveMicroVMAgentsDigest(agentKind string) (string, error) {
	if agentKind != "" {
		actx, acancel := context.WithTimeout(context.Background(), pinnedAgentFetchTimeout)
		defer acancel()
		rec, _, err := EnsureAgentsDiskFor(actx, agentKind)
		if err != nil {
			return "", err
		}
		return rec.Digest, nil
	}
	actx, acancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer acancel()
	if sources, err := PinnedAgentSources(actx, runtime.GOARCH); err == nil && len(sources) > 0 {
		if rec, _, err := ImageStore().EnsureAgentsDisk(actx, sources, hostAgentsDiskOptions()); err == nil && rec.Digest != "" {
			return rec.Digest, nil
		}
	}
	// Never fall back to LatestAgentsDisk(): an upgraded host may still carry
	// a legacy pre-0061 host-installed disk in images/agents/latest.json.
	return "", nil
}

func resolveMicroVMImage(query string) (api.ImageRecord, error) {
	store := ImageStore()
	q := strings.TrimSpace(query)
	if q != "" && q != "default" {
		rec, _, err := store.Get(q)
		if err != nil {
			return api.ImageRecord{}, imageProtoError(err)
		}
		return rec, nil
	}
	if dp, err := image.DefaultForArch(runtime.GOARCH); err == nil {
		if rec, _, gerr := store.Get(dp.PlatformDigest); gerr == nil {
			return rec, nil
		}
	}
	list, err := store.List()
	if err != nil {
		return api.ImageRecord{}, imageProtoError(err)
	}
	for _, rec := range list {
		if rec.Arch == "" || rec.Arch == runtime.GOARCH {
			return rec, nil
		}
	}
	return api.ImageRecord{}, UserError("image_missing", "no microvm root image is stored on this host", brand.Name+" image pull default <host>")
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
