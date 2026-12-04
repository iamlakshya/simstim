package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/none"
)

// isWalled reports whether m runs inside an isolation wall (process, gvisor,
// microvm or plain). Unwalled sessions driven by the "none" driver run on the
// supervisor path (usesSupervisor) but are not walled: no egress proxy, policy,
// namespaces or sandbox mounts apply (isolation spec 21.6).
func isWalled(m *Manifest) bool {
	if m == nil || m.Wall == nil || m.Wall.Driver == api.LevelNone {
		return false
	}
	return m.Wall.Driver != "" || (m.Wall.Level != "" && m.Wall.Level != api.LevelNone)
}

// isWallNone reports whether m runs an unwalled session on the supervisor path
// using the "none" wall driver (isolation spec 21.6).
func isWallNone(m *Manifest) bool {
	return m != nil && m.Wall != nil && m.Wall.Driver == none.DriverName
}

// usesSupervisor reports whether m starts under a supervisor and guest init:
// either a walled session or an unwalled session using the "none" driver.
func usesSupervisor(m *Manifest) bool {
	return isWalled(m) || isWallNone(m)
}

// newNoneWallRecord builds the manifest wall record for an unwalled session
// running on the supervisor path via the "none" driver (isolation spec 21.6),
// recording any downgrade metadata without turning it into a walled session.
func newNoneWallRecord(a NewArgs, now time.Time) *WallRecord {
	w := &WallRecord{
		Level:  api.LevelNone,
		Driver: none.DriverName,
		Floor:  a.WallFloor,
		At:     now,
	}
	if a.DowngradedFrom != "" || a.Downgrade {
		from := a.DowngradedFrom
		if from == "" {
			from = a.WallFloor
		}
		if from == "" {
			from = "default"
		}
		w.DowngradedFrom = from
	}
	return w
}

func prepareNoneWall(ctx context.Context, m *Manifest) error {
	if !isWallNone(m) {
		return nil
	}
	exe, err := holderExecutable()
	if err != nil {
		return err
	}
	_, err = (none.Driver{}).Prepare(ctx, wall.Spec{
		ID:         m.ID,
		SessionDir: paths.SessionDir(m.ID),
		Helper:     exe,
	})
	return err
}

func worktreeBaseName(name, cwd string) string {
	if strings.TrimSpace(name) != "" {
		return name
	}
	return filepath.Base(cwd)
}

// startSupervisor is launchSupervisor. Tests replace it.
var (
	startSupervisor        = launchSupervisor
	startSupervisorContext = launchSupervisorContext
)

// startSessionProc starts either the supervisor (for walled and none-driver
// sessions) or the legacy direct holder (for manifests without a wall driver).
func startSessionProc(m *Manifest) error {
	if usesSupervisor(m) {
		if err := prepareNoneWall(context.Background(), m); err != nil {
			return err
		}
		return startSupervisor(m)
	}
	return startHolder(m)
}

// startSessionProcContext starts either the supervisor or the legacy holder
// while honouring ctx cancellation during launch and socket wait.
func startSessionProcContext(ctx context.Context, m *Manifest) error {
	if usesSupervisor(m) {
		if err := prepareNoneWall(ctx, m); err != nil {
			return err
		}
		return startSupervisorContext(ctx, m)
	}
	return launchHolderContext(ctx, m)
}

// fillWallInfo copies the trusted wall record and claimed flag onto a session row.
func fillWallInfo(info *SessionInfo, m *Manifest) {
	if m.Wall != nil {
		fillWallRecord(info, m)
	}
	if m.Policy != nil {
		info.LayersHash = m.Policy.LayersHash
		if info.Wall != nil && m.Policy.Sandbox.Wall != "" && m.Policy.Sandbox.Wall != "auto" && m.Policy.Sandbox.Wall != info.Wall.Level {
			info.Wall.NextLevel = m.Policy.Sandbox.Wall
		}
	}
	if len(m.Layers) > 0 {
		info.Lockdown = grant.HasLockdownLayer(m.Layers)
	}
	if len(m.RepoSections) > 0 {
		info.RepoSections = slices.Clone(m.RepoSections)
	}
	info.Claimed = m.Status.Claimed && info.Alive && info.State != StateLost
	if info.Alive {
		if len(m.GrantedPorts) > 0 {
			info.Ports = slices.Clone(m.GrantedPorts)
		}
		if len(m.Held) > 0 {
			info.Held = slices.Clone(m.Held)
		}
		if m.SSHConnections > 0 {
			info.SSHConnections = m.SSHConnections
		}
	}
}

func fillWallRecord(info *SessionInfo, m *Manifest) {
	imgRef, imgDigest := wallImageRefAndDigest(m)
	info.Wall = &api.WallInfo{
		Level:             m.Wall.Level,
		Driver:            m.Wall.Driver,
		Version:           m.Wall.Version,
		Runtime:           m.Wall.Runtime,
		KernelVersion:     wallKernelVersion(m.Wall),
		Floor:             m.Wall.Floor,
		DowngradedFrom:    m.Wall.DowngradedFrom,
		Preset:            m.Wall.Preset,
		PackageManagers:   m.Wall.PackageManagers,
		MinReleaseAge:     m.Wall.MinReleaseAge,
		Image:             imgRef,
		ImageDigest:       imgDigest,
		System:            m.Wall.System,
		Docker:            m.Wall.Docker,
		Sudo:              m.Wall.Sudo,
		GuestHome:         m.Wall.GuestHome,
		WorkspaceGuest:    m.Wall.WorkspaceGuest,
		Checkpoints:       effectiveCheckpoints(m),
		CheckpointsPaused: m.Wall.CheckpointsPaused,
		CheckpointsOff:    m.Wall.CheckpointsOff,
		MemoryKept:        m.Wall.MemoryKept && !info.Alive && info.State == StateStopped,
		OwnAccount:        m.Wall.OwnAccount,
		Slot:              m.Wall.Slot,
	}
	if len(m.Wall.BoundSecrets) > 0 {
		info.BoundSecrets = make([]string, 0, len(m.Wall.BoundSecrets))
		for _, b := range m.Wall.BoundSecrets {
			info.BoundSecrets = append(info.BoundSecrets, b.Name)
		}
	}
	if len(m.Wall.ExposedSecrets) > 0 {
		info.ExposedSecrets = slices.Clone(m.Wall.ExposedSecrets)
	}
	info.Unknown = m.Wall.Unknown
	info.Profile = m.Wall.Profile
	info.Repo = m.Wall.Repo
	if len(m.Wall.SSHKeys) > 0 {
		info.SSHKeys = slices.Clone(m.Wall.SSHKeys)
	}
}

func wallImageRefAndDigest(m *Manifest) (ref, digest string) {
	if m.Wall != nil {
		ref = m.Wall.ImageRef
	}
	if m.Image == nil {
		return ref, ""
	}
	if ref == "" {
		ref = m.Image.Ref
	}
	if m.Image.PlatformDigest != "" {
		return ref, m.Image.PlatformDigest
	}
	return ref, m.Image.Digest
}

func wallKernelVersion(w *WallRecord) string {
	if w == nil {
		return ""
	}
	for _, asset := range w.RuntimeAssets {
		if asset.Kind == "kernel" && strings.TrimSpace(asset.Version) != "" {
			return strings.TrimSpace(asset.Version)
		}
	}
	return supply.KernelVersionFromRuntime(w.Runtime)
}

func fillAgentManifest(m *Manifest, userArgv, argv, initialArgv []string, agent agents.Agent, known, inline bool, hooks []string, sessionUUID string) {
	if len(initialArgv) > 0 {
		m.Agent.LaunchArgv = slices.Clone(initialArgv)
	}
	if len(userArgv) > 0 {
		// A restore or a resume runs the user's own command again, unless
		// the agent resumes its own session by ID (resumeArgv).
		m.Agent.Command = slices.Clone(argv)
	}
	if !known {
		return
	}
	m.Agent.ResumeArgv = agent.Resume
	m.Agent.ForkArgv = agent.Fork
	m.Agent.ContinueArgv = agent.Continue
	m.Agent.Hooks = hooks
	if inline {
		m.Agent.Inline = agent.Inline.Args
	}
	// The agent gets the ID only through its command. A command of the
	// user's own passes it only with the {session_uuid} placeholder, and
	// a resume by an ID that the agent never got would find nothing.
	if agent.IDCapture == "choose" && passesID(argv, sessionUUID) {
		m.Agent.AgentSessionID = sessionUUID
		m.Agent.IDSource = "chosen"
	}
}

// newWalled creates a session that runs under a supervisor and guest init.
// Its environment comes from the fixed base of spec 4.2, never from LoginEnv.
func newWalled(a NewArgs) (_ *SessionInfo, err error) {
	if err := checkMicroVMOnlyOptions(a); err != nil {
		return nil, err
	}
	switch a.Wall {
	case "microvm":
		return newMicroVMWalled(a)
	case "process":
		return newProcessWalled(a)
	case "gvisor":
		return newGVisorWalled(a)
	case "plain":
		return newPlainWalled(a)
	default:
		return nil, UserError("wall_unavailable", fmt.Sprintf("wall %q is not available in this build", a.Wall),
			"Use --wall microvm, --wall gvisor, --wall process, or --wall none for an unwalled session.")
	}
}

func newPlainWalled(a NewArgs) (_ *SessionInfo, err error) {
	if err := checkNewSessionArgs(a); err != nil {
		return nil, err
	}
	ws, err := checkWalledSettings(a)
	if err != nil {
		return nil, err
	}
	argv, kind, agent, known, err := pickAgent(a)
	if err != nil {
		return nil, err
	}
	id := NewID()
	cwd, missing, err := resolveNewCwd(id, a)
	if err != nil {
		return nil, err
	}
	secrets, err := checkSecrets(a.Secrets)
	if err != nil {
		return nil, err
	}
	inline := a.Inline && known && len(a.Argv) == 0 && agent.Inline.Has()
	argv, hooks, sessionUUID := agentArgv(argv, a, agent, known, inline)

	// Only PATH from the login shell is consulted to resolve the agent binary
	// (spec 7.1). No other variable from LoginEnv enters the walled session.
	searchPath := walledSearchPath()
	launchBin := launchProgram(argv, a.InitialArgv)
	resolved, err := lookPath(launchBin, searchPath)
	if err != nil {
		return nil, UserError("agent_missing", launchBin+" is not installed on this host", "Install it on the host, then try again.")
	}
	cleanupDir, err := ensureNewCwd(cwd, missing, a)
	if err != nil {
		return nil, err
	}
	var gi *GitInfo
	defer func() {
		if err != nil && cleanupUnadmittedSession(id, gi) && cleanupDir != nil {
			cleanupDir()
		}
	}()
	if a.Worktree {
		n := a.Name
		if strings.TrimSpace(n) == "" {
			n = filepath.Base(cwd)
		}
		gi, err = makeWorktree(cwd, n, id, a.Base)
		if err != nil {
			return nil, err
		}
		cwd = gi.Worktree
	}
	sessHooks, err := setupHooks(a, cwd, gi)
	if err != nil {
		return nil, err
	}
	guestHome := filepath.Join(paths.SessionDir(id), "home")
	if err := paths.EnsurePrivateDir(guestHome); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(a.Name)
	if name == "" {
		name = folderName(cwd)
	}
	env, term := walledEnv(a, id, guestHome, resolved, agent, inline)
	env = applyUserAndIdentityEnv(env, a.Env, id, a.HostName, kind, name, true)
	sshKeys, err := resolvePlainSSHKeys(a.SSHKeys, secrets)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	m := &Manifest{
		Schema: 1, ID: id, Name: name, CreatedAt: now, HostVersion: version.Version,
		Agent:   AgentInfo{Kind: kind, Argv: argv},
		Cwd:     cwd,
		Env:     env,
		Term:    TermInfo{Term: term, Cols: a.Cols, Rows: a.Rows},
		Limits:  resolveSessionLimits(a.MemoryMax, a.CPUs, a.DiskMax, kind, true),
		Run:     Runtime{Socket: paths.Socket(id), BootID: BootID()},
		Status:  Status{State: StateStarting, Since: now},
		Restart: Restart{Policy: "resume", MaxAttempts: 3},
		Wall: &WallRecord{
			Level:           "none",
			Driver:          "plain",
			Version:         version.Version,
			Floor:           a.WallFloor,
			DowngradedFrom:  a.DowngradedFrom,
			At:              now,
			PackageManagers: ws.pkgLevel,
			MinReleaseAge:   ws.minAge,
			ModelBudget:     ws.modelBudget,
			UploadBudget:    ws.uploadBudget,
			SandboxEnv:      filterSandboxEnv(a.Env, a.SandboxEnv),
			IdleStop:        ws.idleStop,
			SSHKeys:         sshKeys,
			Decoys:          resolveMergedDecoys(nil, a.Decoys),
		},
		HostName:         a.HostName,
		SandboxName:      name,
		CopyIn:           a.CopyIn,
		RemoveOnExit:     a.RemoveOnExit,
		RemoveWaitAttach: a.RemoveWaitAttach,
		PlacedBy:         strings.TrimSpace(a.PlacedBy),
		PlaceReason:      strings.TrimSpace(a.PlaceReason),
	}
	m.Limits.MaxRunSeconds = a.MaxRunSeconds
	if ws.modelBudget > 0 {
		m.Usage = &api.SessionUsage{Budget: ws.modelBudget}
	}
	m.Git = gi
	if gi != nil && gi.BaseSHA != "" {
		m.SeedHeads = map[string]string{m.Cwd: gi.BaseSHA}
	}
	m.Secrets = secrets
	m.SetupHook, m.ResumeHook, m.StopHook, m.SetupHash = sessHooks.setup, sessHooks.resume, sessHooks.stop, sessHooks.hash
	m.RunHook = m.SetupHook
	fillAgentManifest(m, a.Argv, argv, a.InitialArgv, agent, known, inline, hooks, sessionUUID)
	if a.DeferStart {
		return saveDeferredSessionWithNeed(m, a.Need)
	}
	return startSessionWithNeed(m, a.Secrets, a.Need)
}

// cleanupUnadmittedSession removes pre-created session directories and git
// worktrees when New fails before persisting manifest.json (for example on an
// admission refusal), and reports whether the session was unadmitted so callers
// apply the same guard to any extra workspace folders they created.
// Post-admission errors that keep a StateErrored manifest leave the session
// directory untouched.
func cleanupUnadmittedSession(id string, gi *GitInfo) bool {
	if _, statErr := os.Stat(paths.Manifest(id)); !errors.Is(statErr, os.ErrNotExist) {
		return false
	}
	if gi != nil {
		_, _ = removeWorktree(gi)
	}
	_ = removeSessionDir(paths.SessionDir(id))
	return true
}

func resolvePlainSSHKeys(requested, secrets []string) ([]string, error) {
	var out []string
	for _, k := range requested {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if !slices.Contains(secrets, k) {
			return nil, UserError("bad_secret", "SSH key "+k+" was requested without its key material", "Update the client and try again.")
		}
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

// walledSearchPath returns only the PATH value used on the trusted side to
// locate the agent binary, never passing the rest of LoginEnv to the session.
func walledSearchPath() string {
	if login, err := LoginEnv(15 * time.Second); err == nil {
		if p := envValue(login, "PATH"); p != "" {
			return p
		}
	}
	return os.Getenv("PATH")
}

// walledEnv constructs the agent's environment from the fixed base of spec 4.2,
// never from LoginEnv.
func walledEnv(a NewArgs, id, guestHome, resolvedBin string, agent agents.Agent, inline bool) (env []string, term string) {
	term = a.Term
	if !HasTerminfo(term) {
		term = "xterm-256color"
	}
	colorterm := a.ColorTerm
	if colorterm == "" {
		colorterm = "truecolor"
	}
	pathDirs := []string{"/usr/local/bin", "/usr/bin", "/bin"}
	if binDir := filepath.Dir(resolvedBin); binDir != "" && binDir != "." && !slices.Contains(pathDirs, binDir) {
		pathDirs = append([]string{binDir}, pathDirs...)
	}
	// Fixed base from spec 4.2: HOME, USER, LOGNAME, LANG, PATH, terminal vars,
	// session ID, and optional agent inline vars. Guest init sets HOOK_SOCK.
	env = []string{
		"HOME=" + guestHome,
		"USER=agent",
		"LOGNAME=agent",
		"LANG=C.UTF-8",
		"PATH=" + strings.Join(pathDirs, string(os.PathListSeparator)),
		"TERM=" + term,
		"COLORTERM=" + colorterm,
		brand.Env("SESSION") + "=" + id,
	}
	if a.TermProgram != "" {
		env = append(env, "TERM_PROGRAM="+a.TermProgram)
	}
	if a.TermProgramVersion != "" {
		env = append(env, "TERM_PROGRAM_VERSION="+a.TermProgramVersion)
	}
	if inline {
		for k, v := range agent.Inline.Env {
			if v != "" {
				env = append(env, k+"="+v)
			}
		}
	}
	for k, v := range agent.SandboxEnv {
		if v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env, term
}

func cleanWalledRuntimeFiles(id string) {
	_ = os.RemoveAll(paths.GuestRuntimeDir(id))
	_ = os.RemoveAll(paths.PortDir(id))
	_ = os.Remove(paths.VMMSocket(id))
	_ = os.Remove(paths.VsockSocket(id))
	_ = os.Remove(paths.VMMSocketDir(id))
}
