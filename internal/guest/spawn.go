package guest

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	pendingExecTTL     = 30 * time.Second
	maxPendingExecs    = 64
	defaultKillGraceMS = 3000
	maxKillGraceMS     = 30000
)

func (r *runner) handleMoreCtl(ctx context.Context, reply func(any, *proto.Error), req proto.Request) {
	switch req.Op {
	case "spawn":
		var a SpawnReq
		if err := json.Unmarshal(req.Args, &a); err != nil {
			reply(nil, &proto.Error{Code: "bad_request", Message: "invalid spawn request", Hint: "Update the host helper."})
			return
		}
		startReplied := make(chan struct{})
		res, perr := r.spawnHolder(ctx, a, startReplied)
		reply(res, perr)
		close(startReplied)
	case "kill_session":
		var a KillSessionReq
		if err := json.Unmarshal(req.Args, &a); err != nil || a.Session == "" {
			reply(nil, &proto.Error{Code: "bad_request", Message: "invalid kill_session request", Hint: "Pass a session id."})
			return
		}
		r.killHolder(a)
		reply(map[string]any{}, nil)
	case "exec":
		var a ExecReq
		if err := json.Unmarshal(req.Args, &a); err != nil {
			reply(nil, &proto.Error{Code: "bad_request", Message: "invalid exec request", Hint: "Update the host helper."})
			return
		}
		if perr := r.registerExec(a); perr != nil {
			reply(nil, perr)
			return
		}
		reply(map[string]any{}, nil)
	case "freeze":
		var a FreezeReq
		if len(req.Args) > 0 {
			if err := json.Unmarshal(req.Args, &a); err != nil {
				reply(nil, &proto.Error{Code: "bad_request", Message: "invalid freeze request", Hint: "Update the host helper."})
				return
			}
		}
		r.mu.Lock()
		stopping := r.stopping
		r.mu.Unlock()
		if stopping {
			reply(nil, &proto.Error{Code: "freeze_failed", Message: "the sandbox is shutting down", Hint: "Start a new session."})
			return
		}
		res, perr := r.freezer.freeze(a.MaxMS, a.Renew)
		reply(res, perr)
	case "thaw":
		if perr := r.freezer.thaw(); perr != nil {
			reply(nil, perr)
			return
		}
		reply(map[string]bool{"thawed": true}, nil)
	case "refs":
		reply(RefsResp{Refs: r.collectRefs(ctx, "")}, nil)
	case "ports":
		reply(r.listSandboxPorts(), nil)
	case "changes":
		var a ChangesReq
		if len(req.Args) > 0 {
			if err := json.Unmarshal(req.Args, &a); err != nil {
				reply(nil, &proto.Error{Code: "bad_request", Message: "invalid changes request", Hint: "Update the host helper."})
				return
			}
		}
		reply(r.collectChanges(a), nil)
	case "prepare_pause", "cancel_pause", "resume":
		r.handlePauseCtl(ctx, reply, req)
	default:
		reply(nil, &proto.Error{Code: "unknown_op", Message: "unknown ctl op " + req.Op, Hint: "Update the host helper."})
	}
}

func (r *runner) spawnHolder(ctx context.Context, a SpawnReq, startReplied <-chan struct{}) (*SpawnResp, *proto.Error) {
	if a.Session == "" || len(a.Argv) == 0 {
		return nil, &proto.Error{Code: "bad_request", Message: "spawn requires session and argv", Hint: "Update the host helper."}
	}
	cwd := a.Cwd
	proxyURL := a.ProxyURL
	boundPlaceholders := append([]string(nil), a.BoundPlaceholders...)
	r.mu.Lock()
	if cwd == "" {
		cwd = r.baseCwd
	}
	if proxyURL == "" {
		proxyURL = r.proxyURL
	}
	r.mu.Unlock()
	res, perr := r.startHolder(ctx, StartReq{
		Session:           a.Session,
		Name:              a.Name,
		Agent:             a.Agent,
		Argv:              a.Argv,
		Env:               a.Env,
		Secrets:           a.Secrets,
		Cwd:               cwd,
		Term:              a.Term,
		Cols:              a.Cols,
		Rows:              a.Rows,
		RunHook:           a.RunHook,
		Notes:             a.Notes,
		AgentID:           a.AgentID,
		IDSource:          a.IDSource,
		WallLevel:         a.WallLevel,
		ImageRef:          a.ImageRef,
		ProxyURL:          proxyURL,
		BoundSecretEnv:    a.BoundSecretEnv,
		BoundPlaceholders: boundPlaceholders,
		SubscriptionRoute: a.SubscriptionRoute,
		RequireUnit:       a.RequireUnit,
	}, startReplied)
	if perr != nil {
		return nil, perr
	}
	return &SpawnResp{
		PID:       res.AgentPID,
		HolderPID: res.HolderPID,
		Cols:      res.Cols,
		Rows:      res.Rows,
	}, nil
}

func (r *runner) killHolder(a KillSessionReq) {
	r.mu.Lock()
	mh := r.holders[a.Session]
	if mh == nil {
		r.mu.Unlock()
		return
	}
	delete(r.holders, a.Session)
	if r.stoppingHolders == nil {
		r.stoppingHolders = map[*managedHolder]struct{}{}
	}
	r.stoppingHolders[mh] = struct{}{}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.stoppingHolders, mh)
		r.mu.Unlock()
	}()

	graceMS := a.GraceMS
	if graceMS <= 0 {
		graceMS = defaultKillGraceMS
	} else if graceMS > maxKillGraceMS {
		graceMS = maxKillGraceMS
	}
	grace := time.Duration(graceMS) * time.Millisecond
	if mh.cmd != nil && mh.cmd.Process != nil {
		_ = mh.cmd.Process.Signal(syscall.SIGTERM)
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-mh.done:
	case <-timer.C:
		terminateManagedHolder(mh)
	}
}

func (r *runner) applyFirstStartSeeds(ctx context.Context, a StartReq) *proto.Error {
	if r.opts.MicroVM {
		return nil
	}
	stageDir := filepath.Join(r.runDir, "seed-stage")
	if err := applySandboxedSeedStageWith(ctx, stageDir, a.WorkspaceGuest, r.startManagedCmd); err != nil {
		return &proto.Error{
			Code:    "seed_failed",
			Message: err.Error(),
			Hint:    "Ensure the session image includes git and check the staged repository, then try again.",
		}
	}
	return nil
}

func (r *runner) prepareSessionEnv(runCtx, startCtx context.Context, a StartReq, first bool, helperExe string) ([]string, *proto.Error) {
	if first {
		return r.prepareFirstSessionEnv(runCtx, startCtx, a, helperExe)
	}
	if r.opts.WallNone {
		r.mu.Lock()
		base := append([]string(nil), r.baseEnv...)
		r.mu.Unlock()
		return mergeEnvSlices(base, a.Env), nil
	}
	r.mu.Lock()
	base := append([]string(nil), r.baseEnv...)
	caPath := r.caPath
	caBundlePath := r.caBundlePath
	hasAgent := r.sshAgent != nil
	agentSock := ""
	if hasAgent {
		agentSock = r.sshAgent.Path()
	}
	r.mu.Unlock()
	agentEnv := mergeEnvSlices(base, a.Env)
	agentEnv = applyStartCaches(a, agentEnv)
	agentEnv, err := applyStartGateway(a, agentEnv, r.opts.MicroVM)
	if err != nil {
		return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check the agent's model gateway configuration."}
	}
	agentEnv, err = applyStartCA(r.runDir, r.opts.MicroVM, a, caPath, caBundlePath, agentEnv)
	if err != nil {
		return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check the session CA certificate configuration."}
	}
	if r.opts.MicroVM {
		agentEnv = ensureAgentsPath(agentEnv, r.agentsBinDir())
	}
	agentEnv = withEnvVar(agentEnv, "BROWSER", BrowserHelperPath(r.runDir))
	if hasAgent {
		agentEnv = withEnvVar(agentEnv, "SSH_AUTH_SOCK", agentSock)
	} else {
		agentEnv = withoutEnvVar(agentEnv, "SSH_AUTH_SOCK")
	}
	return agentEnv, nil
}

func (r *runner) prepareFirstSessionEnv(runCtx, startCtx context.Context, a StartReq, helperExe string) ([]string, *proto.Error) {
	if r.opts.WallNone {
		agentEnv := append([]string(nil), a.Env...)
		base := stripSessionEnv(agentEnv)
		r.mu.Lock()
		r.baseEnv = base
		r.baseCwd = a.Cwd
		r.initialized = true
		r.mu.Unlock()
		return agentEnv, nil
	}
	if perr := r.applyFirstStartSeeds(startCtx, a); perr != nil {
		return nil, perr
	}
	agentEnv, err := applyStartPackageSettings(a, a.Env)
	if err != nil {
		return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check sandbox.package_managers and network.min_release_age."}
	}
	agentEnv = applyStartCaches(a, agentEnv)
	if err := applyStartMirrorHome(a, agentEnv); err != nil {
		return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check mirrored laptop settings and git identity."}
	}
	if err := applyStartDecoys(a, agentEnv); err != nil {
		return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check the sandbox home permissions."}
	}
	var caPath, caBundlePath string
	if strings.TrimSpace(a.CACertPEM) != "" {
		caPath, caBundlePath, err = writeSessionCA(r.runDir, a.CACertPEM, r.opts.MicroVM)
		if err != nil {
			return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check the session CA certificate configuration."}
		}
		// Apply generic CA vars to the shared base environment so ctl exec and
		// child agents trust the session CA, while keeping agent-specific CAEnv
		// keys scoped to each agent's own prepareSessionEnv call.
		agentEnv = applyCAEnv(caPath, caBundlePath, "", agentEnv)
	}
	if r.opts.MicroVM {
		agentEnv = ensureAgentsPath(agentEnv, r.agentsBinDir())
	}
	agentEnv = withEnvVar(agentEnv, "BROWSER", BrowserHelperPath(r.runDir))
	if a.SSHAgent {
		sockPath, serr := r.ensureSSHAgent(runCtx)
		if serr != nil {
			return nil, &proto.Error{Code: "start_failed", Message: serr.Error(), Hint: "Check /run permissions inside the sandbox."}
		}
		agentEnv = withEnvVar(agentEnv, "SSH_AUTH_SOCK", sockPath)
		if a.ProxyURL != "" {
			if werr := writeGuestSSHProxyConfig(envLookup(agentEnv, "HOME"), helperExe, r.opts.MicroVM); werr != nil {
				fmt.Fprintf(os.Stderr, "guest: write ssh proxy config: %v\n", werr)
			}
		}
	} else {
		agentEnv = withoutEnvVar(agentEnv, "SSH_AUTH_SOCK")
	}
	if h := envLookup(agentEnv, "HOME"); h != "" {
		_ = os.Setenv("HOME", h)
	}
	// Capture r.baseEnv before applying primary-agent gateway variables,
	// placeholders and agent-specific CA keys so spawned child agents do not
	// inherit primary provider routing or placeholders.
	base := stripSessionEnv(agentEnv)
	agentEnv, err = applyStartGateway(a, agentEnv, r.opts.MicroVM)
	if err != nil {
		return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check the agent's model gateway configuration."}
	}
	agentEnv = applyCAEnv(caPath, caBundlePath, a.Agent, agentEnv)
	r.mu.Lock()
	r.baseEnv = base
	r.baseCwd = a.Cwd
	r.guestHome = envLookup(agentEnv, "HOME")
	r.workspaceGuest = a.WorkspaceGuest
	r.cacheDirs = append([]string(nil), a.CacheDirs...)
	r.proxyURL = a.ProxyURL
	r.caPath = caPath
	r.caBundlePath = caBundlePath
	r.mu.Unlock()
	if err := r.restoreKeepFileList(a.Keep); err != nil {
		return nil, &proto.Error{
			Code:    "start_failed",
			Message: fmt.Sprintf("restore kept files: %v", err),
			Hint:    "Check permissions and free disk space for kept session files.",
		}
	}
	r.mu.Lock()
	r.keepFiles = append([]string(nil), a.Keep...)
	r.mu.Unlock()
	if a.ForkFromID != "" {
		if err := r.renameForkBranches(startCtx, a, agentEnv); err != nil {
			return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check the git repository inside the forked workspace."}
		}
	}
	if r.opts.MicroVM {
		chownPathForAgent(envLookup(agentEnv, "HOME"), a.WorkspaceGuest)
	}
	r.mu.Lock()
	r.initialized = true
	r.mu.Unlock()
	return agentEnv, nil
}

func (r *runner) execBaseEnv(extra []string) []string {
	r.mu.Lock()
	base := append([]string(nil), r.baseEnv...)
	r.mu.Unlock()
	if len(base) == 0 {
		base = os.Environ()
	}
	return mergeEnvSlices(base, extra)
}
