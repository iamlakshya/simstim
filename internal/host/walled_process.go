package host

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/image"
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
	boundSecrets, exposedSecrets, sshKeys, err := resolveProcessSecrets(agent, known, secrets, a.SecretBinds, a.ExposedSecrets, ws.classifierKey(), a.SSHKeys...)
	if err != nil {
		return nil, err
	}
	subscriptionAuth := detectSubscriptionAuth(agent, known, boundSecrets, exposedSecrets)

	imgRec, rootfsDir, err := resolveSandboxedWallImage(a)
	if err != nil {
		return nil, err
	}

	id := NewID()
	inline := a.Inline && known && len(a.Argv) == 0 && agent.Inline.Has()
	hookBin := guestHookHelperPath()
	argv = expandSandboxShell(argv, a.Shell, rootfsDir)
	argv, hooks, sessionUUID := processAgentArgv(argv, a, agent, known, inline, hookBin)

	wsHost, wsGuest, gi, missing, err := prepareProcessWorkspace(a, id, guestHome)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			cleanupUnadmittedSession(id, gi)
			if len(missing) > 0 {
				removeFolders(missing)
			}
		}
	}()

	imageRef := imageRefLabel(imgRec.Ref, a.Image, imgRec.PlatformDigest, imgRec.Digest)
	guestArg0, extraRO, extraPathDirs, err := resolveWalledCommand(a, kind, agent, known, argv[0], wsGuest, rootfsDir, imageRef)
	if err != nil {
		return nil, err
	}
	sessSetup, err := resolveSandboxedSetupHooks(a, wsHost, wsGuest, wsHost == paths.WorkDir(id), gi)
	if err != nil {
		return nil, err
	}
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
	rpol, err := resolveWalledPolicy(a, name, kind, ws)
	if err != nil {
		return nil, err
	}
	preset := rpol.preset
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
		Layers:       rpol.layers,
		Policy:       rpol.policy,
		RepoSections: slices.Clone(a.RepoSections),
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
			ImageRef:         a.Image,
			Keep:             keepFiles,
			Shell:            strings.TrimSpace(a.Shell),
			NetworkLAN:       rpol.lan,
			Decoys:           rpol.decoys,
			Unknown:          rpol.unknown,
			Hold:             rpol.hold,
			AskOpen:          rpol.askOpen,
			Profile:          strings.TrimSpace(a.Profile),
			Repo:             repoName,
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
	m.Limits.MaxRunSeconds = a.MaxRunSeconds
	if rpol.modelBudget > 0 {
		m.Usage = &api.SessionUsage{Budget: rpol.modelBudget}
	}
	m.Git = gi
	if gi != nil && gi.BaseSHA != "" {
		m.SeedHeads = map[string]string{m.Cwd: gi.BaseSHA}
	}
	m.Secrets = secrets
	applyWalledSetupHooks(m, sessSetup)
	fillAgentManifest(m, a.Argv, argv, agent, known, inline, hooks, sessionUUID)
	if a.DeferStart {
		return saveDeferredSessionWithNeed(m, a.Need)
	}
	return startSessionWithNeed(m, a.Secrets, a.Need)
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
		guestHome := strings.TrimSpace(a.GuestHome)
		if guestHome == "" {
			guestHome = process.GuestHome
		}
		argv[0] = path.Join(guestHome, strings.TrimPrefix(argv[0], "~/"))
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

// resolveWalledCommand resolves the command to run inside a process or gVisor
// wall. Known agents always come from their pinned, SHA-256-verified release in
// the host's content-addressed artefact cache — never from ~/.local or host
// PATH (decision 0061). Shells and custom commands resolve strictly against the
// session's pinned image rootfs or guest paths.
func resolveWalledCommand(a NewArgs, kind string, agent agents.Agent, known bool, arg0, wsGuest, rootfsDir, imageRef string) (guestArg0 string, extraRO []WallMount, extraPathDirs []string, err error) {
	if len(a.Argv) == 0 && kind == "shell" {
		mounts, pathDirs := mapCachedAgentMounts(CachedPinnedAgents(runtime.GOARCH))
		return resolveSandboxShell(a.Shell, rootfsDir), mounts, pathDirs, nil
	}
	if len(a.Argv) == 0 && known {
		actx, acancel := context.WithTimeout(context.Background(), pinnedAgentFetchTimeout)
		pa, perr := EnsurePinnedAgent(actx, agent, runtime.GOARCH)
		acancel()
		if perr != nil {
			return "", nil, nil, perr
		}
		g0, mounts, pathDirs := mapPinnedAgentMounts(pa, CachedPinnedAgents(runtime.GOARCH))
		return g0, mounts, pathDirs, nil
	}
	resolved, rerr := resolveWalledCustomCommand(arg0, wsGuest, rootfsDir, imageRef)
	if rerr != nil {
		return "", nil, nil, rerr
	}
	mounts, pathDirs := mapCachedAgentMounts(CachedPinnedAgents(runtime.GOARCH))
	return resolved, mounts, pathDirs, nil
}

// resolveWalledCustomCommand resolves a user-supplied custom command (-- <cmd>)
// strictly against the session's pinned image rootfs or explicit guest paths
// (under wsGuest, /opt/agents/..., or non-escaping relative ./...). Host
// ~/.local, host /usr and user PATH directories are never consulted (decision 0061).
func resolveWalledCustomCommand(name, wsGuest, rootfsDir, imageRef string) (string, error) {
	if strings.HasPrefix(name, "./") {
		clean := path.Clean(name)
		if clean != "." && clean != ".." && !strings.HasPrefix(clean, "../") {
			return "./" + clean, nil
		}
	}
	if strings.HasPrefix(name, "/") {
		clean := path.Clean(name)
		if isGuestSubpath(clean, wsGuest) || isGuestSubpath(clean, "/opt/agents") {
			return clean, nil
		}
		name = clean
	}
	if inImg, ok := resolveInRootfs(rootfsDir, name); ok {
		return inImg, nil
	}
	detail := ""
	if !strings.Contains(name, "/") {
		detail = "not found on PATH"
	}
	wsHint := "/work"
	if wsGuest != "" {
		wsHint = wsGuest
	}
	return "", UserError("agent_missing", programNotFoundInImageMessage(name, imageRef, detail), "Use a command in the session image, a path under "+wsHint+", or a pinned --agent.")
}

func isGuestSubpath(cleanPath, dir string) bool {
	if dir == "" {
		return false
	}
	base := path.Clean(dir)
	if base == "/" {
		return false
	}
	return strings.HasPrefix(cleanPath, base+"/")
}

// prepareProcessWorkspace resolves the host workspace directory and its guest
// mount target. A default "~" (host home), "/", or SeedWorkspace is redirected
// to a private per-session folder so a process wall never mounts host $HOME.
func prepareProcessWorkspace(a NewArgs, id, guestHome string) (wsHost, wsGuest string, gi *GitInfo, missing []string, err error) {
	var customGuest string
	if strings.TrimSpace(a.WorkspaceGuest) != "" {
		customGuest, err = resolveMirrorWorkspaceGuest(a.WorkspaceGuest, guestHome)
		if err != nil {
			return "", "", nil, nil, err
		}
	}
	var createdPrivateDir bool
	var createdFolders []string
	var createdGit *GitInfo
	defer func() {
		if err == nil {
			return
		}
		if createdGit != nil {
			_ = rollBackWorktree(createdGit, err)
		}
		if createdPrivateDir {
			_ = os.RemoveAll(paths.WorkDir(id))
		}
		if len(createdFolders) > 0 {
			removeFolders(createdFolders)
		}
	}()

	hostHome, _ := os.UserHomeDir()
	raw := strings.TrimSpace(a.Cwd)
	cwd := expandHome(raw)
	cleanCwd := filepath.Clean(cwd)
	isDefaultOrHome := a.SeedWorkspace || raw == "" || raw == "~" || cleanCwd == "/" || (hostHome != "" && cleanCwd == filepath.Clean(hostHome))
	if isDefaultOrHome && !a.Worktree {
		wsHost = paths.WorkDir(id)
		if err = paths.EnsurePrivateDir(wsHost); err != nil {
			return "", "", nil, nil, err
		}
		createdPrivateDir = true
		wsGuest = "/work/scratch"
		if customGuest != "" {
			wsGuest = customGuest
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
		if err = makeFolders(cwd); err != nil {
			return "", "", nil, nil, err
		}
		createdFolders = missing
	}
	if a.Worktree {
		n := a.Name
		if strings.TrimSpace(n) == "" {
			n = filepath.Base(cwd)
		}
		gi, err = makeWorktree(cwd, n, id, a.Base)
		if err != nil {
			return "", "", nil, nil, err
		}
		createdGit = gi
		cwd = gi.Worktree
	}
	wsGuest = process.WorkspaceGuestPath(cwd)
	if customGuest != "" {
		wsGuest = customGuest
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

func resolveSandboxedWallImage(a NewArgs) (api.ImageRecord, string, error) {
	imgCtx, imgCancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer imgCancel()
	query := strings.TrimSpace(a.Image)
	if d := strings.TrimSpace(a.ImageDigest); d != "" {
		query = d
	}
	imgRec, rootfsDir, err := ensureWallRootfs(imgCtx, query)
	if err != nil {
		return api.ImageRecord{}, "", err
	}
	if want := strings.TrimSpace(a.ImageRootHash); want != "" && !strings.EqualFold(strings.TrimSpace(imgRec.RootHash), want) {
		got := strings.TrimSpace(imgRec.RootHash)
		if got == "" {
			got = "none"
		}
		return api.ImageRecord{}, "", UserError(
			image.CodeRootMismatch,
			fmt.Sprintf("image %s has root hash %s on this host, expected %s", imgRec.Ref, got, want),
			fmt.Sprintf("Remove it with `%s image rm %s <host>` and save or pull it again.", brand.Name, imgRec.PlatformDigest),
		)
	}
	return imgRec, rootfsDir, nil
}
