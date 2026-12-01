package guest

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/proto"
)

func (r *runner) startHolder(ctx context.Context, a StartReq, startReplied <-chan struct{}) (*StartResp, *proto.Error) {
	if err := ctx.Err(); err != nil {
		return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Try again."}
	}
	if a.Session == "" {
		return nil, &proto.Error{Code: "bad_request", Message: "missing session id", Hint: "Pass a session id in start."}
	}
	if r.opts.Docker && findDockerd(r.opts.DockerdPaths...) == "" {
		return nil, &proto.Error{
			Code:    "docker_missing",
			Message: "this microvm image has no dockerd",
			Hint:    "Pass --image with an image that includes Docker, or omit --docker.",
		}
	}
	exe, perr := guestHelperExecutable()
	if perr != nil {
		return nil, perr
	}
	first, releaseStart, perr := r.claimHolderStart(a.Session)
	if perr != nil {
		return nil, perr
	}
	defer releaseStart()

	sockPath, hookPath, manifestPath, logPath, err := r.holderPaths(a.Session, first)
	if err != nil {
		return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check /run permissions inside the sandbox."}
	}

	agentEnv, perr := r.prepareSessionEnv(ctx, a, first, exe)
	if perr != nil {
		return nil, perr
	}
	agentEnv = withEnvVar(agentEnv, brand.Env("HOOK_SOCK"), hookPath)
	agentEnv = withEnvVar(agentEnv, brand.Env("SESSION"), a.Session)

	cfgBytes, skipNote, perr := r.marshalHolderStartConfig(a, agentEnv)
	if perr != nil {
		return nil, perr
	}
	mh, evR, perr := r.launchHolderProcess(ctx, exe, a, sockPath, hookPath, manifestPath, logPath, agentEnv, cfgBytes)
	if perr != nil {
		return nil, perr
	}
	return r.awaitHolderStart(ctx, a, mh, evR, startReplied, skipNote)
}

func guestHelperExecutable() (string, *proto.Error) {
	if exe := os.Getenv(brand.Env("GUEST_HELPER")); exe != "" {
		return exe, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check the host helper installation."}
	}
	return exe, nil
}

func (r *runner) claimHolderStart(sessionID string) (first bool, release func(), perr *proto.Error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.holders[sessionID]; dup {
		return false, nil, &proto.Error{
			Code:    "already_exists",
			Message: "session " + sessionID + " is already running",
			Hint:    "Use a new session id or stop the existing session first.",
		}
	}
	if r.starting == nil {
		r.starting = map[string]struct{}{}
	}
	if _, dup := r.starting[sessionID]; dup {
		return false, nil, &proto.Error{
			Code:    "already_exists",
			Message: "session " + sessionID + " is already starting",
			Hint:    "Wait for the session to start or use a different session id.",
		}
	}
	r.starting[sessionID] = struct{}{}
	first = !r.initialized
	release = func() {
		r.mu.Lock()
		delete(r.starting, sessionID)
		r.mu.Unlock()
	}
	return first, release, nil
}

func (r *runner) marshalHolderStartConfig(a StartReq, agentEnv []string) (cfgBytes []byte, skipNote string, perr *proto.Error) {
	runHook, runHookKind, skipNote := verifyGuestRunHook(a)
	notes := append([]string(nil), a.Notes...)
	if skipNote != "" {
		notes = append(notes, skipNote)
	}
	m := host.Manifest{
		Schema:  1,
		ID:      a.Session,
		Name:    a.Name,
		Agent:   host.AgentInfo{Kind: a.Agent, Argv: a.Argv, AgentSessionID: a.AgentID, IDSource: a.IDSource},
		Cwd:     a.Cwd,
		Env:     agentEnv,
		Term:    host.TermInfo{Term: a.Term, Cols: a.Cols, Rows: a.Rows},
		RunHook: runHook,
	}
	if a.RepoRoot != "" {
		m.Git = &host.GitInfo{RepoRoot: a.RepoRoot}
	}
	applyGuestWallMeta(&m, a, r.opts)
	startCfg := host.GuestStartConfig{
		Manifest:    m,
		SecretEnv:   a.Secrets,
		Notes:       notes,
		RunHookKind: runHookKind,
		WorktreeNew: a.WorktreeNew,
	}
	if r.opts.MicroVM && os.Geteuid() == 0 {
		startCfg.AgentUID = GuestAgentUID
		startCfg.AgentGID = GuestAgentGID
		startCfg.AgentGroups = r.agentGroups()
		startCfg.HolderUID = GuestHolderUID
		startCfg.HolderGID = GuestHolderGID
		startCfg.HookGID = GuestAgentGID
		startCfg.AgentCgroup = r.agentCgroupDir()
	}
	cfgBytes, err := json.Marshal(startCfg)
	if err != nil {
		return nil, "", &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Retry starting the session."}
	}
	return cfgBytes, skipNote, nil
}

func (r *runner) launchHolderProcess(
	ctx context.Context,
	exe string,
	a StartReq,
	sockPath, hookPath, manifestPath, logPath string,
	agentEnv []string,
	cfgBytes []byte,
) (*managedHolder, *os.File, *proto.Error) {
	evR, evW, err := os.Pipe()
	if err != nil {
		return nil, nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check file descriptor limits on the host."}
	}

	cmd := exec.CommandContext(context.WithoutCancel(ctx), exe, "holder", a.Session)
	cmd.Stdin = bytes.NewReader(cfgBytes)
	devnull, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if devnull != nil {
		cmd.Stdout, cmd.Stderr = devnull, devnull
	}
	cmd.ExtraFiles = []*os.File{evW}
	cmd.Env = guestHolderEnv(sockPath, hookPath, manifestPath, logPath, r.opts.WallNone)

	r.mu.Lock()
	err = cmd.Start()
	if err == nil {
		r.managed[cmd.Process.Pid] = struct{}{}
	}
	r.mu.Unlock()
	_ = evW.Close()
	if devnull != nil {
		_ = devnull.Close()
	}
	if err != nil {
		_ = evR.Close()
		return nil, nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check the host helper binary."}
	}

	mh := &managedHolder{
		id:             a.Session,
		sock:           sockPath,
		cwd:            a.Cwd,
		workspaceGuest: a.WorkspaceGuest,
		env:            append([]string(nil), agentEnv...),
		cmd:            cmd,
		done:           make(chan struct{}),
	}
	go func() {
		_ = cmd.Wait()
		r.mu.Lock()
		delete(r.managed, cmd.Process.Pid)
		r.mu.Unlock()
		close(mh.done)
	}()
	return mh, evR, nil
}

func (r *runner) awaitHolderStart(
	ctx context.Context,
	a StartReq,
	mh *managedHolder,
	evR *os.File,
	startReplied <-chan struct{},
	skipNote string,
) (*StartResp, *proto.Error) {
	started := make(chan host.GuestEvent, 1)
	go r.readHolderEvents(ctx, a.Session, evR, started, startReplied)

	select {
	case ev, ok := <-started:
		if !ok {
			return nil, &proto.Error{Code: "start_failed", Message: "the guest holder exited before starting the agent", Hint: "Check the session logs."}
		}
		if ev.Type == "start_failed" {
			msg := ev.Reason
			if msg == "" {
				msg = "the guest holder could not start the agent"
			}
			return nil, &proto.Error{Code: "start_failed", Message: msg, Hint: "Check the session command and logs."}
		}
		r.mu.Lock()
		mh.holderPID = ev.HolderPID
		mh.agentPID = ev.AgentPID
		mh.cols = ev.Cols
		mh.rows = ev.Rows
		r.holders[a.Session] = mh
		r.initialized = true
		r.mu.Unlock()
		if skipNote != "" {
			r.emitAfterStart(ctx, startReplied, Event{Type: "setup_skipped", Session: a.Session, Detail: a.RunHook, Reason: skipNote})
		}
		return &StartResp{HolderPID: ev.HolderPID, AgentPID: ev.AgentPID, Cols: ev.Cols, Rows: ev.Rows, CtlPorts: true}, nil
	case <-ctx.Done():
		_ = mh.cmd.Process.Kill()
		return nil, &proto.Error{Code: "start_failed", Message: ctx.Err().Error(), Hint: "Try again."}
	case <-time.After(20 * time.Second):
		_ = mh.cmd.Process.Kill()
		return nil, &proto.Error{Code: "start_failed", Message: "the guest holder did not start in time", Hint: "Try again."}
	}
}
