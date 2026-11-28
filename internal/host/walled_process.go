package host

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

// probeProcessWall checks whether this host can run bubblewrap process walls.
// Tests replace it.
var probeProcessWall = func(ctx context.Context) (ok bool, ver, reason, fix string) {
	p := process.Driver{}.Probe(ctx)
	return p.OK, p.Version, p.Reason, p.Fix
}

func newProcessWalled(a NewArgs) (_ *SessionInfo, err error) {
	pctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	ok, bwrapVer, reason, fix := probeProcessWall(pctx)
	cancel()
	if !ok {
		if fix == "" {
			fix = "Install bubblewrap on the host and check host doctor."
		}
		return nil, UserError("wall_setup", reason, fix)
	}
	return newSandboxedWalled(a, "process", process.DriverName, bwrapVer)
}

func newSandboxedWalled(a NewArgs, level, driver, ver string) (_ *SessionInfo, err error) {
	if err := checkNewSessionArgs(a); err != nil {
		return nil, err
	}
	ws, err := checkWalledSettings(a)
	if err != nil {
		return nil, err
	}
	keepCaches := true
	if a.KeepCaches != nil {
		keepCaches = *a.KeepCaches
	}
	cacheDirs, err := sandbox.ResolveCaches(keepCaches, a.Caches)
	if err != nil {
		msg, hint := err.Error(), "Check sandbox.caches in config.toml or hosts.toml."
		if before, after, ok := strings.Cut(msg, ". Try: "); ok {
			msg, hint = before, after
		}
		return nil, UserError("cache_path_invalid", msg, hint)
	}
	keepFiles, err := validateKeepFiles(a.Keep)
	if err != nil {
		return nil, err
	}
	guestHome, err := resolveMirrorGuestHome(a.GuestHome)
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
	boundSecrets, exposedSecrets, sshKeys, err := resolveProcessSecrets(agent, known, secrets, a.SecretBinds, a.ExposedSecrets, a.SSHKeys...)
	if err != nil {
		return nil, err
	}
	subscriptionAuth := detectSubscriptionAuth(agent, known, boundSecrets, exposedSecrets)

	imgCtx, imgCancel := context.WithTimeout(context.Background(), 5*time.Minute)
	imgRec, rootfsDir, err := ensureWallRootfs(imgCtx, a.Image)
	imgCancel()
	if err != nil {
		return nil, err
	}

	id := NewID()
	inline := a.Inline && known && len(a.Argv) == 0 && agent.Inline.Has()
	hookBin := guestHookHelperPath()
	argv = expandSandboxShell(argv, a.Shell, rootfsDir)
	argv, hooks, sessionUUID := processAgentArgv(argv, a, agent, known, inline, hookBin)

	var (
		guestArg0     string
		extraRO       []WallMount
		extraPathDirs []string
	)
	if inImg, ok := resolveInRootfs(rootfsDir, argv[0]); ok {
		guestArg0 = inImg
	} else {
		searchPath := processSearchPath(agent)
		resolved, rerr := resolveAgentBinary(argv[0], searchPath, agent)
		if rerr != nil {
			return nil, UserError("agent_missing", argv[0]+" is not installed on this host or in the session image", "Install it or use an image that includes it, then try again.")
		}
		guestArg0, extraRO, extraPathDirs = mapAllAgentMounts(resolved, searchPath, agent)
	}

	wsHost, wsGuest, gi, missing, err := prepareProcessWorkspace(a, id, guestHome)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil && len(missing) > 0 {
			removeFolders(missing)
		}
	}()
	guestCwd, err := resolveMirrorGuestCwd(a.GuestCwd, wsGuest)
	if err != nil {
		return nil, err
	}

	argv[0] = guestArg0
	name := strings.TrimSpace(a.Name)
	if name == "" {
		name = folderName(wsGuest)
	}
	env, term := processWalledEnv(a, id, guestHome, extraPathDirs, agent, inline)
	env = applyUserAndIdentityEnvWithBrowser(env, a.Env, id, a.HostName, kind, name, process.GuestRunDir()+"/browser")

	repoName := strings.TrimSpace(a.Repo)
	if repoName == "" && wsHost != "" {
		repoName = detectHostRepoOrigin(wsHost)
	}
	preset := string(egress.PresetOpen)
	if ws.preset != "" {
		preset = ws.preset
	}
	now := time.Now().UTC()
	m := &Manifest{
		Schema: 1, ID: id, Name: name, CreatedAt: now, HostVersion: version.Version,
		Agent:   AgentInfo{Kind: kind, Argv: argv},
		Cwd:     guestCwd,
		Env:     env,
		Term:    TermInfo{Term: term, Cols: a.Cols, Rows: a.Rows},
		Limits:  resolveSessionLimits(a.MemoryMax, a.CPUs, a.DiskMax, kind, true),
		Run:     Runtime{Socket: paths.Socket(id), BootID: BootID()},
		Status:  Status{State: StateStarting, Since: now},
		Restart: Restart{Policy: "resume", MaxAttempts: 3},
		Task:    strings.TrimSpace(a.Task),
		Image: &ManifestImage{
			Ref:            imgRec.Ref,
			Digest:         imgRec.Digest,
			PlatformDigest: imgRec.PlatformDigest,
			RootHash:       imgRec.RootHash,
		},
		Wall: &WallRecord{
			Level:            level,
			Driver:           driver,
			Version:          ver,
			Floor:            a.WallFloor,
			DowngradedFrom:   a.DowngradedFrom,
			Preset:           preset,
			WorkspaceHost:    wsHost,
			WorkspaceGuest:   wsGuest,
			GuestHome:        storedGuestHome(a.GuestHome, guestHome),
			GitUserName:      api.CleanGitIdentityValue(a.GitUserName),
			GitUserEmail:     api.CleanGitIdentityValue(a.GitUserEmail),
			StateDirs:        allAgentStateDirs(),
			CacheDirs:        cacheDirs,
			ExtraRO:          extraRO,
			At:               now,
			PolicyTOML:       buildSessionPolicyTOML(preset, ws),
			PackageManagers:  ws.pkgLevel,
			MinReleaseAge:    ws.minAge,
			ModelBudget:      ws.modelBudget,
			UploadBudget:     ws.uploadBudget,
			SandboxEnv:       filterSandboxEnv(a.Env, a.SandboxEnv),
			BoundSecrets:     boundSecrets,
			ExposedSecrets:   exposedSecrets,
			SSHKeys:          sshKeys,
			SubscriptionAuth: subscriptionAuth,
			IdleStop:         ws.idleStop,
			ImageRef:         a.Image,
			Keep:             keepFiles,
			Shell:            strings.TrimSpace(a.Shell),
			NetworkLAN:       ws.lan,
			Unknown:          ws.unknown,
			Hold:             ws.hold,
			AskOpen:          ws.askOpen,
			Profile:          strings.TrimSpace(a.Profile),
			Repo:             repoName,
		},
		HostName:         a.HostName,
		SandboxName:      name,
		CopyIn:           a.CopyIn,
		RemoveOnExit:     a.RemoveOnExit,
		RemoveWaitAttach: a.RemoveWaitAttach,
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
	fillAgentManifest(m, a.Argv, argv, agent, known, inline, hooks, sessionUUID)
	if a.DeferStart {
		return saveDeferredSession(m)
	}
	return startSession(m, a.Secrets)
}

func guestHookHelperPath() string {
	base := brand.HostBinary
	if exe, err := holderExecutable(); err == nil && filepath.Base(exe) != "" {
		base = filepath.Base(exe)
	}
	return process.GuestHelperDir() + "/" + base
}

func expandSandboxShell(argv []string, preferred, rootfs string) []string {
	out := slices.Clone(argv)
	for i, s := range out {
		if s == "$SHELL" {
			out[i] = resolveSandboxShell(preferred, rootfs)
		}
	}
	return out
}

func processAgentArgv(argv []string, a NewArgs, agent agents.Agent, known, inline bool, hookBin string) (out, hooks []string, sessionUUID string) {
	vars := map[string]string{"session_uuid": newUUID()}
	if known && len(a.Argv) == 0 && len(a.AgentArgs) > 0 && agentArgsSelectSession(a.AgentArgs) {
		argv = stripSessionIDFlag(argv)
	}
	argv = agents.Expand(argv, vars)
	for i, s := range argv {
		if s == "$SHELL" {
			if sh := strings.TrimSpace(a.Shell); sh != "" {
				argv[i] = sh
			} else {
				argv[i] = "/bin/sh"
			}
		}
	}
	if strings.HasPrefix(argv[0], "~/") {
		argv[0] = expandHome(argv[0])
	}
	if known && len(agent.Hooks) > 0 && len(a.Argv) == 0 {
		hooks = hookArgsWithBin(agent.Hooks, hookBin)
		argv = append(argv, hooks...)
	}
	if inline {
		argv = append(argv, agent.Inline.Args...)
	}
	if known && len(a.Argv) == 0 && len(a.AgentArgs) > 0 {
		argv = append(argv, a.AgentArgs...)
	}
	return argv, hooks, vars["session_uuid"]
}

// processSearchPath returns PATH from the login shell plus common user agent
// bin folders (such as ~/.local/bin) used only on the trusted side to find the
// agent binary; never passed into the sandbox.
func processSearchPath(agent agents.Agent) string {
	base := walledSearchPath()
	home, _ := os.UserHomeDir()
	var extras []string
	if home != "" {
		extras = append(extras, filepath.Join(home, ".local", "bin"))
		if agent.Setup != nil {
			for _, p := range agent.Setup.Paths {
				dir := filepath.Dir(expandHome(p))
				if dir != "" && dir != "." && !slices.Contains(extras, dir) {
					extras = append(extras, dir)
				}
			}
		}
	}
	if len(extras) == 0 {
		return base
	}
	if base == "" {
		return strings.Join(extras, string(os.PathListSeparator))
	}
	return base + string(os.PathListSeparator) + strings.Join(extras, string(os.PathListSeparator))
}

func resolveAgentBinary(name, searchPath string, agent agents.Agent) (string, error) {
	if p, err := lookPath(name, searchPath); err == nil {
		return p, nil
	}
	if !strings.Contains(name, "/") && agent.Setup != nil {
		for _, p := range agent.Setup.Paths {
			cand := expandHome(p)
			if filepath.Base(cand) == name {
				if fi, err := os.Stat(cand); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
					return cand, nil
				}
			}
		}
	}
	return "", os.ErrNotExist
}

// prepareProcessWorkspace resolves the host workspace directory and its guest
// mount target. A default "~" (host home), "/", or SeedWorkspace is redirected
// to a private per-session folder so a process wall never mounts host $HOME.
func prepareProcessWorkspace(a NewArgs, id, guestHome string) (wsHost, wsGuest string, gi *GitInfo, missing []string, err error) {
	hostHome, _ := os.UserHomeDir()
	raw := strings.TrimSpace(a.Cwd)
	cwd := expandHome(raw)
	cleanCwd := filepath.Clean(cwd)
	isDefaultOrHome := a.SeedWorkspace || raw == "" || raw == "~" || cleanCwd == "/" || (hostHome != "" && cleanCwd == filepath.Clean(hostHome))
	if isDefaultOrHome && !a.Worktree {
		wsHost = paths.WorkDir(id)
		if err := paths.EnsurePrivateDir(wsHost); err != nil {
			return "", "", nil, nil, err
		}
		wsGuest = "/work/scratch"
		if strings.TrimSpace(a.WorkspaceGuest) != "" {
			wsGuest, err = resolveMirrorWorkspaceGuest(a.WorkspaceGuest, guestHome)
			if err != nil {
				return "", "", nil, nil, err
			}
		}
		return wsHost, wsGuest, nil, nil, nil
	}
	missing, err = checkFolder(cwd, a.Worktree)
	if err != nil {
		return "", "", nil, nil, err
	}
	if len(missing) > 0 {
		if !a.MakeFolder {
			return "", "", nil, nil, folderQuestion(cwd)
		}
		if err := makeFolders(cwd); err != nil {
			return "", "", nil, nil, err
		}
	}
	if a.Worktree {
		n := a.Name
		if strings.TrimSpace(n) == "" {
			n = filepath.Base(cwd)
		}
		gi, err = makeWorktree(cwd, n, id, a.Base)
		if err != nil {
			return "", "", nil, missing, err
		}
		cwd = gi.Worktree
	}
	wsGuest = process.WorkspaceGuestPath(cwd)
	if strings.TrimSpace(a.WorkspaceGuest) != "" {
		wsGuest, err = resolveMirrorWorkspaceGuest(a.WorkspaceGuest, guestHome)
		if err != nil {
			return "", "", nil, missing, err
		}
	}
	return cwd, wsGuest, gi, missing, nil
}

func processWalledEnv(a NewArgs, id, guestHome string, extraPathDirs []string, agent agents.Agent, inline bool) (env []string, term string) {
	if guestHome == "" {
		guestHome = process.GuestHome
	}
	term = a.Term
	if !HasTerminfo(term) {
		term = "xterm-256color"
	}
	colorterm := a.ColorTerm
	if colorterm == "" {
		colorterm = "truecolor"
	}
	pathDirs := append([]string(nil), extraPathDirs...)
	for _, d := range []string{"/usr/local/bin", "/usr/bin", "/bin"} {
		pathDirs = appendUnique(pathDirs, d)
	}
	vars := map[string]string{
		"HOME":                   guestHome,
		"USER":                   "agent",
		"LOGNAME":                "agent",
		"LANG":                   "C.UTF-8",
		"PATH":                   strings.Join(pathDirs, string(os.PathListSeparator)),
		"TERM":                   term,
		"COLORTERM":              colorterm,
		brand.Env("SESSION"):     id,
		"HTTP_PROXY":             process.GuestProxyURL,
		"HTTPS_PROXY":            process.GuestProxyURL,
		"ALL_PROXY":              process.GuestProxyURL,
		"http_proxy":             process.GuestProxyURL,
		"https_proxy":            process.GuestProxyURL,
		"all_proxy":              process.GuestProxyURL,
		"NO_PROXY":               "localhost,127.0.0.1,::1",
		"no_proxy":               "localhost,127.0.0.1,::1",
		"NODE_USE_ENV_PROXY":     "1",
		"npm_config_proxy":       process.GuestProxyURL,
		"npm_config_https_proxy": process.GuestProxyURL,
		"CARGO_HTTP_PROXY":       process.GuestProxyURL,
	}
	maps.Copy(vars, agent.ProxyEnv)
	maps.Copy(vars, agent.SandboxEnv)
	if a.TermProgram != "" {
		vars["TERM_PROGRAM"] = a.TermProgram
	}
	if a.TermProgramVersion != "" {
		vars["TERM_PROGRAM_VERSION"] = a.TermProgramVersion
	}
	if inline {
		for k, v := range agent.Inline.Env {
			if v != "" {
				vars[k] = v
			}
		}
	}
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	env = make([]string, 0, len(keys))
	for _, k := range keys {
		env = append(env, k+"="+vars[k])
	}
	return env, term
}
