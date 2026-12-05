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
	startCtx, first, finishStart, perr := r.beginHolderStart(ctx, a.Session)
	if perr != nil {
		return nil, perr
	}
	defer finishStart()

	sockPath, hookPath, manifestPath, logPath, err := r.holderPaths(a.Session, first)
	if err != nil {
		return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check /run permissions inside the sandbox."}
	}

	agentEnv, perr := r.prepareSessionEnv(ctx, startCtx, a, first, exe)
	if perr != nil {
		return nil, perr
	}
	agentEnv = withEnvVar(agentEnv, brand.Env("HOOK_SOCK"), hookPath)
	agentEnv = withEnvVar(agentEnv, brand.Env("SESSION"), a.Session)

	cfgBytes, skipNote, perr := r.marshalHolderStartConfig(startCtx, a, agentEnv)
	if perr != nil {
		return nil, perr
	}
	mh, evR, perr := r.launchHolderProcess(ctx, exe, a, sockPath, hookPath, manifestPath, logPath, agentEnv, cfgBytes)
	if perr != nil {
		return nil, perr
	}
	return r.awaitHolderStart(ctx, startCtx, a, mh, evR, startReplied, skipNote)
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

var verifyRunHookFn = verifyGuestRunHook

func (r *runner) marshalHolderStartConfig(ctx context.Context, a StartReq, agentEnv []string) (cfgBytes []byte, skipNote string, perr *proto.Error) {
	runHook, runHookKind, skipNote := verifyRunHookFn(ctx, a)
	if err := ctx.Err(); err != nil {
		return nil, "", &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Try again."}
	}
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
	if !r.isIsolatedPIDNS() {
		startCfg.HostPeerCheck = true
		startCfg.InitPID = os.Getpid()
		r.mu.Lock()
		if a.RequireUnit {
			r.requireUnit = true
		}
		requireUnit := a.RequireUnit || r.requireUnit
		unitID := r.primarySession
		r.mu.Unlock()
		if unitID == "" {
			unitID = a.Session
		}
		startCfg.RequireUnit = requireUnit
		startCfg.UnitSessionID = unitID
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
	var initPidfd *os.File
	if !r.isIsolatedPIDNS() {
		initPidfd, err = openSelfPidfd()
		if err != nil {
			_ = evR.Close()
			_ = evW.Close()
			if devnull != nil {
				_ = devnull.Close()
			}
			return nil, nil, &proto.Error{
				Code:    "start_failed",
				Message: err.Error(),
				Hint:    "Run on Linux 5.3 or later with pidfd support, or start a walled session.",
			}
		}
		if initPidfd != nil {
			cmd.ExtraFiles = append(cmd.ExtraFiles, initPidfd)
			cmd.Env = append(cmd.Env, brand.Env("GUEST_INIT_PIDFD")+"=4")
		}
	}

	mh, err := r.launchTrackedHolder(a.Session, cmd, sockPath, a.Cwd, a.WorkspaceGuest, agentEnv)
	_ = evW.Close()
	if initPidfd != nil {
		_ = initPidfd.Close()
	}
	if devnull != nil {
		_ = devnull.Close()
	}
	if err != nil {
		_ = evR.Close()
		return nil, nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check the host helper binary."}
	}
	return mh, evR, nil
}

func (r *runner) awaitHolderStart(
	runCtx context.Context,
	startCtx context.Context,
	a StartReq,
	mh *managedHolder,
	evR *os.File,
	startReplied <-chan struct{},
	skipNote string,
) (*StartResp, *proto.Error) {
	started := make(chan host.GuestEvent, 1)
	r.bgWG.Add(1)
	go func() {
		defer r.bgWG.Done()
		r.readHolderEvents(runCtx, a.Session, evR, started, startReplied)
	}()

	select {
	case ev, ok := <-started:
		if !ok {
			terminateManagedHolder(mh)
			return nil, &proto.Error{Code: "start_failed", Message: "the guest holder exited before starting the agent", Hint: "Check the session logs."}
		}
		if ev.Type == "start_failed" {
			terminateManagedHolder(mh)
			msg := ev.Reason
			if msg == "" {
				msg = "the guest holder could not start the agent"
			}
			return nil, &proto.Error{Code: "start_failed", Message: msg, Hint: "Check the session command and logs."}
		}
		if !r.registerStartedHolder(a.Session, mh, ev) {
			terminateManagedHolder(mh)
			return nil, &proto.Error{Code: "start_failed", Message: "the sandbox is shutting down", Hint: "Start a new session."}
		}
		if skipNote != "" {
			r.emitAfterStart(runCtx, startReplied, Event{Type: "setup_skipped", Session: a.Session, Detail: a.RunHook, Reason: skipNote})
		}
		return &StartResp{HolderPID: ev.HolderPID, AgentPID: ev.AgentPID, Cols: ev.Cols, Rows: ev.Rows, CtlPorts: true}, nil
	case <-startCtx.Done():
		terminateManagedHolder(mh)
		return nil, &proto.Error{Code: "start_failed", Message: startCtx.Err().Error(), Hint: "Try again."}
	case <-time.After(20 * time.Second):
		terminateManagedHolder(mh)
		return nil, &proto.Error{Code: "start_failed", Message: "the guest holder did not start in time", Hint: "Try again."}
	}
}
