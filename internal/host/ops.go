package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

// UserError is an error with a code and a suggested next step.
func UserError(code, msg, hint string) *proto.Error {
	return &proto.Error{Code: code, Message: msg, Hint: hint}
}

// questionError is a UserError that asks the user something before a start
// can go on. Its data is the question, q. The client asks the user, and
// starts again with the answer.
func questionError(code, msg, hint string, q any) *proto.Error {
	e := UserError(code, msg, hint)
	e.Data, _ = json.Marshal(q)
	return e
}

// NewArgs describes a session to start.
type NewArgs = api.NewArgs

// SessionInfo is one row of the session list.
type SessionInfo = api.SessionInfo

// New starts a session and returns its row.
func New(a NewArgs) (_ *SessionInfo, err error) {
	if err := checkDrain(a.Wall != "" && a.Wall != "none"); err != nil {
		return nil, err
	}
	if err := checkNewArgs(a); err != nil {
		return nil, err
	}
	if strings.TrimSpace(a.In) != "" {
		return SpawnInSandbox(a)
	}
	a, repoNotes, err := applyRepoSandboxFile(a)
	if err != nil {
		return nil, err
	}
	if a.Wall != "" && a.Wall != "none" {
		if err := checkDrain(true); err != nil {
			return nil, err
		}
		info, err := newWalled(a)
		return attachSessionNotes(info, repoNotes), err
	}
	if err := checkMicroVMOnlyOptions(a); err != nil {
		return nil, err
	}
	argv, kind, agent, known, err := pickAgent(a)
	if err != nil {
		return nil, err
	}
	id := unusedID()
	cwd, missing, err := resolveNewCwd(id, a)
	if err != nil {
		return nil, err
	}
	secrets, err := checkSecrets(a.Secrets)
	if err != nil {
		return nil, err
	}
	login, err := LoginEnv(15 * time.Second)
	if err != nil {
		login = os.Environ()
	}
	name := strings.TrimSpace(a.Name)
	if name == "" {
		name = folderName(cwd)
	}
	// Find the agent before anything is asked or made. A missing agent
	// leaves nothing behind: no folder, no worktree and no branch.
	inline := a.Inline && known && len(a.Argv) == 0 && agent.Inline.Has()
	env, term := sessionEnv(a, id, login, agent, inline)
	env = applyUserAndIdentityEnv(env, a.Env, id, a.HostName, kind, name, false)
	argv, hooks, sessionUUID := agentArgv(argv, a, agent, known, inline)
	launchBin := launchProgram(argv, a.InitialArgv)
	if _, err := lookPath(launchBin, envValue(env, "PATH")); err != nil {
		return nil, UserError("agent_missing", launchBin+" is not installed on this host", "Install it on the host, then try again.")
	}
	cleanupDir, err := ensureNewCwd(cwd, missing, a)
	if err != nil {
		return nil, err
	}
	if cleanupDir != nil {
		defer func() {
			if err != nil {
				cleanupDir()
			}
		}()
	}
	var gi *GitInfo
	if a.Worktree {
		gi, err = makeWorktree(cwd, worktreeBaseName(a.Name, cwd), id, a.Base)
		if err != nil {
			return nil, err
		}
		cwd = gi.Worktree
	}
	sessHooks, err := setupHooks(a, cwd, gi)
	if err != nil {
		return nil, err
	}
	m := buildManifest(a, id, name, cwd, kind, argv, env, term, secrets, gi, sessHooks, agent, known, inline, hooks, sessionUUID)
	return finishNewSession(a, m, gi, repoNotes)
}

func finishNewSession(a NewArgs, m *Manifest, gi *GitInfo, repoNotes []string) (*SessionInfo, error) {
	var (
		info *SessionInfo
		err  error
	)
	if a.DeferStart {
		info, err = saveDeferredSession(m)
	} else {
		info, err = startSession(m, a.Secrets)
	}
	if err != nil && gi != nil && !exists(paths.Manifest(m.ID)) {
		if derr := discardWorktree(gi); derr != nil {
			err = worktreeStays(err, gi)
		}
	}
	return attachSessionNotes(info, repoNotes), err
}

func checkNewArgs(a NewArgs) error {
	if strings.TrimSpace(a.Name) != "" {
		if err := checkName(a.Name); err != nil {
			return err
		}
	}
	return checkNewSessionArgs(a)
}

func buildManifest(a NewArgs, id, name, cwd, kind string, argv, env []string, term string, secrets []string, gi *GitInfo, sessHooks sessionHooks, agent agents.Agent, known, inline bool, hooks []string, sessionUUID string) *Manifest {
	if name == "" {
		name = folderName(cwd)
	}
	now := time.Now().UTC()
	m := &Manifest{
		Schema: 1, ID: id, Name: name, CreatedAt: now, HostVersion: version.Version,
		Agent: AgentInfo{Kind: kind, Argv: argv},
		Cwd:   cwd, Env: env,
		Term: TermInfo{Term: term, Cols: a.Cols, Rows: a.Rows}, Limits: resolveSessionLimits(a.MemoryMax, a.CPUs, a.DiskMax, kind, false),
		Run: Runtime{Socket: paths.Socket(id), BootID: BootID()}, Status: Status{State: StateStarting, Since: now},
		Restart: Restart{Policy: "resume", MaxAttempts: 3}, HostName: a.HostName, SandboxName: name, CopyIn: a.CopyIn,
		Task: strings.TrimSpace(a.Task), RemoveOnExit: a.RemoveOnExit, RemoveWaitAttach: a.RemoveWaitAttach,
		PlacedBy: strings.TrimSpace(a.PlacedBy), PlaceReason: strings.TrimSpace(a.PlaceReason),
	}
	m.Limits.MaxRunSeconds = a.MaxRunSeconds
	m.Git = gi
	m.Secrets = secrets
	m.SetupHook, m.ResumeHook, m.StopHook, m.SetupHash = sessHooks.setup, sessHooks.resume, sessHooks.stop, sessHooks.hash
	m.RunHook = m.SetupHook
	m.Wall = newNoneWallRecord(a, now)
	fillAgentManifest(m, a.Argv, argv, a.InitialArgv, agent, known, inline, hooks, sessionUUID)
	return m
}

// pickAgent returns the command a new session runs and its kind, and the
// agent from the table that it runs, if any; known is true when the caller
// named that agent.
func pickAgent(a NewArgs) (argv []string, kind string, agent agents.Agent, known bool, err error) {
	kind = a.Agent
	agent, known = agents.Find(a.Agent)
	switch {
	case len(a.Argv) > 0:
		argv = a.Argv
		if kind == "" {
			kind = "custom"
		}
	case known:
		if a.Continue {
			if !agent.SupportsContinueConversation() {
				return nil, "", agent, known, UserError("continue_unsupported",
					agent.Title+" does not support carrying local conversations with --continue",
					"Start a fresh session without --continue.")
			}
			argv = agent.Continue
		} else {
			argv = agent.Launch
		}
	case a.Agent == "":
		kind = agents.DefaultShell()
		agent, _ = agents.Find(kind)
		argv = agent.Launch
	default:
		return nil, "", agent, known, UserError("unknown_agent", fmt.Sprintf("unknown agent %q", a.Agent), "Pick one of the listed agents, or pass a command.")
	}
	return slices.Clone(argv), kind, agent, known, nil
}

// sessionEnv returns the agent's environment: the login environment, the
// terminal's identity, the session's own variables and those of the agent's
// inline mode. It also returns the TERM it chose.
func sessionEnv(a NewArgs, id string, login []string, agent agents.Agent, inline bool) (env []string, term string) {
	var colorterm string
	term, colorterm = resolveTerminalEnv(a)
	extra := map[string]string{
		"TERM": term, "COLORTERM": colorterm,
		"TERM_PROGRAM": a.TermProgram, "TERM_PROGRAM_VERSION": a.TermProgramVersion,
		// Only the hook socket: guest init places hook.sock in GuestRuntimeDir (spec 21.6).
		brand.Env("SESSION"): id, brand.Env("HOOK_SOCK"): paths.GuestHookSocket(id),
	}
	applyAgentEnv(extra, agent, inline, false, false)
	return AgentEnv(login, extra), term
}

// passesID reports whether the command argv hands the agent the ID id, in
// one of its arguments.
func passesID(argv []string, id string) bool {
	return slices.ContainsFunc(argv, func(s string) bool { return strings.Contains(s, id) })
}

// agentArgv fills in the agent's command: its variables, the login shell,
// the home folder, its hooks and its inline mode. It returns the command,
// the hooks' arguments, and the session UUID it chose for the agent.
func agentArgv(argv []string, a NewArgs, agent agents.Agent, known, inline bool) (out, hooks []string, sessionUUID string) {
	vars := map[string]string{"session_uuid": newUUID()}
	if known && len(a.Argv) == 0 && len(a.AgentArgs) > 0 && agentArgsSelectSession(agent, a.AgentArgs) {
		argv = stripSessionIDFlag(agent, argv)
	}
	argv = agents.Expand(argv, vars)
	for i, s := range argv {
		if s == "$SHELL" {
			argv[i] = LoginShell()
		}
	}
	if strings.HasPrefix(argv[0], "~/") {
		argv[0] = expandHome(argv[0])
	}
	if known && len(agent.Hooks) > 0 && len(a.Argv) == 0 {
		hooks = hookArgs(agent.Hooks)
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

// startHolder is launchHolder. Tests replace it.
var startHolder = launchHolder

// startSession saves a new session's manifest, runs host admission for walled
// sandboxes, starts its holder or supervisor, hands it the secrets and waits
// for the agent to start. It returns the session's row.
func startSession(m *Manifest, secrets map[string]api.Secret) (*SessionInfo, error) {
	return startSessionWithNeed(m, secrets, nil)
}

func startSessionLocked(m *Manifest, secrets map[string]api.Secret) (*SessionInfo, error) {
	return startSessionWithNeedLocked(m, secrets, nil)
}

func startSessionWithNeed(m *Manifest, secrets map[string]api.Secret, need *api.Need) (*SessionInfo, error) {
	id := m.ID
	sessDir := paths.SessionDir(id)
	_, statErr := os.Stat(sessDir)
	createdDir := errors.Is(statErr, os.ErrNotExist)
	if err := paths.EnsurePrivateDir(sessDir); err != nil {
		return nil, err
	}
	unlock, err := lockSession(id)
	if err != nil {
		if createdDir {
			_ = removeSessionDir(sessDir)
		}
		return nil, err
	}
	defer func() {
		unlock()
		if createdDir && !exists(paths.Manifest(id)) {
			_ = removeSessionDir(sessDir)
		}
	}()
	return startSessionWithNeedLocked(m, secrets, need)
}

func startSessionWithNeedLocked(m *Manifest, secrets map[string]api.Secret, need *api.Need) (*SessionInfo, error) {
	id := m.ID
	if isWalled(m) && m.SandboxOf == "" {
		if err := admitSandboxWith(m, admitOptions{Verb: "new", Count: 1, Need: need}); err != nil {
			return nil, err
		}
	} else {
		if err := publishUnwalledManifest(m, false, nil); err != nil {
			return nil, err
		}
	}
	logSkippedCopies(id, m.Git)
	if err := startSessionProc(m); err != nil {
		releaseAdmittedReservation(m, err)
		return nil, attachStartSessionData(startFailedError(err), m)
	}
	if err := deliverSecrets(id, secrets); err != nil {
		_ = deleteSessionLocked(id, nil, &DeleteResult{})
		return nil, secretsFailed(err)
	}
	if mm := waitStarted(id, waitStartTimeout(m)); mm != nil {
		if mm.Status.State == StateErrored && mm.Run.AgentPID == 0 {
			// The holder answered on its socket, as it does before the agent
			// starts, and then could not start the agent.
			return nil, attachStartSessionData(erroredStartError(mm, sessionLogPath(mm), 0), mm)
		}
		if mm.Run.Unit == "" && m.Run.Unit != "" && !api.StatusEnded(mm.Status.State, mm.Status.Source) {
			mm.Run.Unit = m.Run.Unit
		}
		m = mm
	}
	info := infoFrom(m, true)
	return &info, nil
}

func infoFrom(m *Manifest, alive bool) SessionInfo {
	st := m.Status
	if !alive && !api.StatusEnded(st.State, st.Source) {
		st.State = StateLost
		if m.Run.BootID != "" && m.Run.BootID != BootID() {
			st.Reason = "the host restarted"
		} else {
			st.Reason = "the session's holder stopped"
		}
	}
	var seedRepos []string
	for _, r := range m.SeedRepos {
		if r.Name != "" {
			seedRepos = append(seedRepos, r.Name)
		}
	}
	memCur, cpuPct := sessionResources(m, st.State, st.Source, alive)
	info := SessionInfo{
		ID: m.ID, Name: m.Name, Agent: m.Agent.Kind, Cwd: m.Cwd,
		State: st.State, Source: st.Source, Since: st.Since, Reason: st.Reason, ExitCode: st.ExitCode, Signal: st.Signal, OOM: st.OOM,
		CreatedAt: m.CreatedAt, LastActivityAt: m.LastActivityAt, LastAttachedAt: m.LastAttachedAt,
		Alive: alive, Unit: m.Run.Unit, MemoryMax: m.Limits.MemoryMax, MemoryCurrent: memCur, CPUPercent: cpuPct,
		CPUs: m.Limits.CPUs, DiskMax: m.Limits.DiskMax, SeedRepos: seedRepos, CopiesPending: m.CopiesPending,
		HostVersion: m.HostVersion, Cols: m.Term.Cols, Rows: m.Term.Rows, MissingSecrets: m.MissingSecrets,
		Secrets: m.Secrets, FullScreen: st.FullScreen && alive,
		DebugUntil: debugUntil(m, alive), Usage: m.Usage.Clone(),
		SandboxOf: m.SandboxOf, ForkOf: m.ForkOf, ForkOfName: m.ForkOfName,
		Task: m.Task, MaxRunSeconds: m.Limits.MaxRunSeconds, RemoveOnExit: m.RemoveOnExit,
		LeftOnLaptop: slices.Clone(m.LeftOnLaptop), PlacedBy: m.PlacedBy, PlaceReason: m.PlaceReason,
		DecoyUsed: m.DecoyUsed, DecoyDetail: m.DecoyDetail,
	}
	fillWallInfo(&info, m)
	return info
}

// debugUntil is when the session's debug stops by itself, while it is on.
func debugUntil(m *Manifest, alive bool) *time.Time {
	if !alive || m.DebugUntil == nil || !m.DebugUntil.After(time.Now()) {
		return nil
	}
	return m.DebugUntil
}

func alive(id string) bool {
	return aliveContext(context.Background(), id)
}

func aliveContext(ctx context.Context, id string) bool {
	d := net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(ctx, "unix", paths.Socket(id))
	if err != nil {
		return false
	}
	c.Close()
	return true
}

const maxListWorkers = 16

// List returns every session on this host, newest first.
func List() ([]SessionInfo, error) {
	ids, err := listSessionIDs()
	if err != nil {
		return nil, fmt.Errorf("list the sessions: %w", err)
	}
	if len(ids) == 0 {
		return []SessionInfo{}, nil
	}
	out := make([]SessionInfo, 0, len(ids))
	workers := min(len(ids), maxListWorkers)
	jobs := make(chan string)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				m, err := LoadManifest(id)
				if err != nil {
					continue
				}
				info := infoFrom(m, alive(id))
				mu.Lock()
				out = append(out, info)
				mu.Unlock()
			}
		}()
	}
	for _, id := range ids {
		jobs <- id
	}
	close(jobs)
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// HolderRequest sends one request to a session's holder.
func HolderRequest(id, op string, args any, timeout time.Duration) (json.RawMessage, error) {
	return HolderRequestContext(context.Background(), id, op, args, timeout)
}

// HolderRequestContext is HolderRequest bounded by ctx as well as timeout.
func HolderRequestContext(ctx context.Context, id, op string, args any, timeout time.Duration) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var rawArgs json.RawMessage
	if args != nil {
		var merr error
		rawArgs, merr = json.Marshal(args)
		if merr != nil {
			return nil, fmt.Errorf("encode %s args: %w", op, merr)
		}
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "unix", paths.Socket(id))
	if err != nil {
		return nil, fmt.Errorf("reach the holder of session %s: %w", id, err)
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()
	w := proto.NewWriter(conn)
	r := bufio.NewReader(conn)
	if err := w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "bridge"}); err != nil {
		return nil, err
	}
	if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
		return nil, errors.New("holder did not answer")
	}
	req := proto.Request{ID: 1, Op: op, Args: rawArgs}
	if err := w.WriteJSON(proto.TRequest, req); err != nil {
		return nil, err
	}
	for {
		f, err := proto.Read(r)
		if err != nil {
			return nil, err
		}
		if f.Type != proto.TResponse {
			continue
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			return nil, fmt.Errorf("read the holder's reply: %w", err)
		}
		if !resp.OK {
			if resp.Error != nil {
				return nil, resp.Error
			}
			return nil, errors.New("request failed")
		}
		return resp.Result, nil
	}
}
