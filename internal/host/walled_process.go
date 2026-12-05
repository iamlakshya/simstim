package host

import (
	"context"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

// probeProcessWall checks whether this host can run bubblewrap process walls.
// Tests replace it.
var probeProcessWall = func(ctx context.Context) (ok bool, ver, reason, fix string) {
	p := process.Driver{}.Probe(ctx)
	return p.OK, p.Version, p.Reason, p.Fix
}

func newProcessWalled(ctx context.Context, a NewArgs) (_ *SessionInfo, err error) {
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	ok, bwrapVer, reason, fix := probeProcessWall(pctx)
	cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !ok {
		if fix == "" {
			fix = "Install bubblewrap on the host and check host doctor."
		}
		return nil, UserError("wall_setup", reason, fix)
	}
	return newSandboxedWalled(ctx, a, "process", process.DriverName, bwrapVer)
}

func newSandboxedWalled(ctx context.Context, a NewArgs, level, driver, ver string) (_ *SessionInfo, err error) {
	if err := checkNewSessionArgs(a); err != nil {
		return nil, err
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
	rpol, err := mergeWalledPolicy(a, ws)
	if err != nil {
		return nil, err
	}
	boundSecrets, exposedSecrets, sshKeys, err := resolveProcessSecrets(agent, known, secrets, a.SecretBinds, a.ExposedSecrets, rpol.classifierKey, a.SSHKeys...)
	if err != nil {
		return nil, err
	}
	subscriptionAuth := detectSubscriptionAuth(agent, known, boundSecrets, exposedSecrets)

	imgRec, rootfsDir, err := resolveSandboxedWallImageContext(ctx, a)
	if err != nil {
		return nil, err
	}

	id := unusedID()
	inline := a.Inline && known && len(a.Argv) == 0 && agent.Inline.Has()
	hookBin := guestHookHelperPath()
	argv = expandSandboxShell(argv, a.Shell, rootfsDir)
	argv, hooks, sessionUUID := processAgentArgv(argv, a, agent, known, inline, hookBin)

	wsHost, wsGuest, gi, missing, err := prepareProcessWorkspace(a, id, guestHome) //nolint:contextcheck // git worktree ops enforce bounded internal timeouts
	if err != nil {
		return nil, err
	}
	defer func() { //nolint:contextcheck // cleanup uses bounded internal timeouts so cancellation still removes unadmitted state
		if err != nil {
			var cleaned bool
			cleaned, err = cleanupUnadmittedSession(err, id, gi)
			if cleaned && len(missing) > 0 {
				removeFolders(missing)
			}
		}
	}()

	imageRef := imageRefLabel(imgRec.Ref, a.Image, imgRec.PlatformDigest, imgRec.Digest)
	launchBin := launchProgram(argv, a.InitialArgv)
	guestArg0, extraRO, extraPathDirs, err := resolveWalledCommandContext(ctx, a, agent, known, launchBin, wsGuest, rootfsDir, imageRef)
	if err != nil {
		return nil, err
	}
	sessSetup, err := resolveSandboxedSetupHooks(a, wsHost, wsGuest, wsHost == paths.WorkDir(id), gi) //nolint:contextcheck // git repo probe enforces bounded internal timeout
	if err != nil {
		gi = nil // resolveSandboxedSetupHooks already called discardWorktreeOnErr
		return nil, err
	}
	guestCwd, err := resolveMirrorGuestCwd(a.GuestCwd, wsGuest)
	if err != nil {
		return nil, err
	}

	argv, initialArgv := applyWalledLaunchArgv(argv, a, agent, known, guestArg0)
	name := defaultProcessSessionName(a, wsGuest, gi)
	env, term := processWalledEnv(a, id, guestHome, extraPathDirs, agent, inline) //nolint:contextcheck // terminfo lookup uses bounded internal timeout
	env = applyUserAndIdentityEnvWithBrowser(env, a.Env, id, a.HostName, kind, name, process.GuestRunDir()+"/browser")

	repoName := strings.TrimSpace(a.Repo)
	if repoName == "" && wsHost != "" {
		repoName = detectHostRepoOrigin(wsHost) //nolint:contextcheck // git repo probe enforces bounded internal timeout
	}
	rpol, err = finalizeWalledPolicyTOML(rpol, name, kind)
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
		level:            level,
		driver:           driver,
		version:          ver,
		wsHost:           wsHost,
		wsGuest:          wsGuest,
		guestHome:        guestHome,
		stateDirs:        allAgentStateDirs(),
		cacheDirs:        cacheDirs,
		keepFiles:        keepFiles,
		extraRO:          extraRO,
		boundSecrets:     boundSecrets,
		exposedSecrets:   exposedSecrets,
		sshKeys:          sshKeys,
		subscriptionAuth: subscriptionAuth,
		repoName:         repoName,
		secrets:          secrets,
	})
	m.Git = gi
	if gi != nil && gi.BaseSHA != "" {
		m.SeedHeads = map[string]string{m.Cwd: gi.BaseSHA}
	}
	applyWalledSetupHooks(m, sessSetup)
	fillAgentManifest(m, a.Argv, argv, initialArgv, agent, known, inline, hooks, sessionUUID)
	if a.DeferStart {
		return saveDeferredSessionWithNeed(m, a.Need) //nolint:contextcheck // admission lock uses bounded internal timeout
	}
	return startSessionWithNeed(m, a.Secrets, a.Need) //nolint:contextcheck // session lock and admission use bounded internal timeouts
}

func applyWalledLaunchArgv(argv []string, a NewArgs, agent agents.Agent, known bool, guestArg0 string) (finalArgv, initialArgv []string) {
	initialArgv = slices.Clone(a.InitialArgv)
	if len(initialArgv) > 0 {
		initialArgv[0] = guestArg0
		if len(a.Argv) == 0 && known && !agent.IsShell && agent.Release != nil {
			argv[0] = "/opt/agents/bin/" + agent.Release.BinaryName(argv[0])
		}
		return argv, initialArgv
	}
	argv[0] = guestArg0
	return argv, nil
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
	if known && len(a.Argv) == 0 && len(a.AgentArgs) > 0 && agentArgsSelectSession(agent, a.AgentArgs) {
		argv = stripSessionIDFlag(agent, argv)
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

func defaultProcessSessionName(a NewArgs, wsGuest string, gi *GitInfo) string {
	if name := strings.TrimSpace(a.Name); name != "" {
		return name
	}
	namePath := wsGuest
	if gi != nil && strings.TrimSpace(a.WorkspaceGuest) == "" {
		if origCwd, isPrivate := resolveProcessCwd(a); !isPrivate || a.Worktree {
			namePath = origCwd
		}
	}
	return folderName(namePath)
}

// resolveWalledCommandContext resolves the command to run inside a process or
// gVisor wall. Known agents always come from their pinned, SHA-256-verified
// release in the host's content-addressed artefact cache — never from ~/.local
// or host PATH (decision 0061). Shells and custom commands resolve strictly
// against the session's pinned image rootfs or guest paths.
func resolveWalledCommandContext(ctx context.Context, a NewArgs, agent agents.Agent, known bool, arg0, wsGuest, rootfsDir, imageRef string) (guestArg0 string, extraRO []WallMount, extraPathDirs []string, err error) {
	if len(a.InitialArgv) > 0 {
		resolved, rerr := resolveWalledCustomCommand(arg0, wsGuest, rootfsDir, imageRef)
		if rerr != nil {
			return "", nil, nil, rerr
		}
		if len(a.Argv) == 0 && known && !agent.IsShell {
			actx, acancel := context.WithTimeout(ctx, pinnedAgentFetchTimeout)
			pa, perr := EnsurePinnedAgent(actx, agent, runtime.GOARCH)
			acancel()
			if perr != nil {
				return "", nil, nil, perr
			}
			_, mounts, pathDirs := mapPinnedAgentMounts(pa, CachedPinnedAgents(runtime.GOARCH))
			return resolved, mounts, pathDirs, nil
		}
		mounts, pathDirs := mapCachedAgentMounts(CachedPinnedAgents(runtime.GOARCH))
		return resolved, mounts, pathDirs, nil
	}
	if len(a.Argv) == 0 && known && agent.IsShell {
		mounts, pathDirs := mapCachedAgentMounts(CachedPinnedAgents(runtime.GOARCH))
		return resolveSandboxShell(a.Shell, rootfsDir), mounts, pathDirs, nil
	}
	if len(a.Argv) == 0 && known {
		actx, acancel := context.WithTimeout(ctx, pinnedAgentFetchTimeout)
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
	customGuest, err := resolveOptionalWorkspaceGuest(a.WorkspaceGuest, guestHome)
	if err != nil {
		return "", "", nil, nil, err
	}
	cwd, isPrivate := resolveProcessCwd(a)
	if isPrivate && !a.Worktree {
		wsHost = paths.WorkDir(id)
		if err = paths.EnsurePrivateDir(wsHost); err != nil {
			return "", "", nil, nil, err
		}
		return wsHost, fallbackString(customGuest, "/work/scratch"), nil, nil, nil
	}
	missing, createdFolders, err := ensureProcessWorkspaceFolder(cwd, a.Worktree, a.MakeFolder)
	if err != nil {
		return "", "", nil, nil, err
	}
	if a.Worktree {
		name := fallbackString(strings.TrimSpace(a.Name), filepath.Base(cwd))
		gi, err = makeWorktree(cwd, name, id, a.Base)
		if err != nil {
			if len(createdFolders) > 0 {
				removeFolders(createdFolders)
			}
			return "", "", nil, nil, err
		}
		cwd = gi.Worktree
	}
	return cwd, fallbackString(customGuest, process.WorkspaceGuestPath(cwd)), gi, missing, nil
}

func resolveOptionalWorkspaceGuest(raw, guestHome string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	return resolveMirrorWorkspaceGuest(raw, guestHome)
}

func resolveProcessCwd(a NewArgs) (cwd string, isDefaultOrHome bool) {
	hostHome, _ := os.UserHomeDir()
	raw := strings.TrimSpace(a.Cwd)
	cwd = expandHome(raw)
	cleanCwd := filepath.Clean(cwd)
	isDefaultOrHome = a.SeedWorkspace || raw == "" || raw == "~" || cleanCwd == "/" || (hostHome != "" && cleanCwd == filepath.Clean(hostHome))
	return cwd, isDefaultOrHome
}

func ensureProcessWorkspaceFolder(cwd string, worktree, makeFolder bool) (missing, created []string, err error) {
	missing, err = checkFolder(cwd, worktree)
	if err != nil || len(missing) == 0 {
		return missing, nil, err
	}
	if !makeFolder {
		return nil, nil, folderQuestion(cwd)
	}
	if err := makeFolders(cwd); err != nil {
		return nil, nil, err
	}
	return missing, missing, nil
}

func processWalledEnv(a NewArgs, id, guestHome string, extraPathDirs []string, agent agents.Agent, inline bool) (env []string, term string) {
	if guestHome == "" {
		guestHome = process.GuestHome
	}
	vars, term := baseTerminalEnvMap(a)
	pathDirs := append([]string(nil), extraPathDirs...)
	for _, d := range []string{"/usr/local/bin", "/usr/bin", "/bin"} {
		pathDirs = appendUnique(pathDirs, d)
	}
	vars["HOME"] = guestHome
	vars["USER"] = "agent"
	vars["LOGNAME"] = "agent"
	vars["LANG"] = "C.UTF-8"
	vars["PATH"] = strings.Join(pathDirs, string(os.PathListSeparator))
	vars[brand.Env("SESSION")] = id
	maps.Copy(vars, sandbox.ProxyEnv(process.GuestProxyURL, agent.ProxyEnv))
	applyAgentEnv(vars, agent, inline, true, false)
	return sortedEnvMap(vars), term
}

func resolveSandboxedWallImage(a NewArgs) (api.ImageRecord, string, error) {
	return resolveSandboxedWallImageContext(context.Background(), a)
}

func resolveSandboxedWallImageContext(ctx context.Context, a NewArgs) (api.ImageRecord, string, error) {
	imgCtx, imgCancel := context.WithTimeout(ctx, 5*time.Minute)
	defer imgCancel()
	query := strings.TrimSpace(a.Image)
	if d := strings.TrimSpace(a.ImageDigest); d != "" {
		query = d
	}
	imgRec, rootfsDir, err := ensureWallRootfs(imgCtx, query)
	if err != nil {
		return api.ImageRecord{}, "", err
	}
	if err := verifyExpectedRootHash(imgRec, a.ImageRootHash); err != nil {
		return api.ImageRecord{}, "", err
	}
	return imgRec, rootfsDir, nil
}
