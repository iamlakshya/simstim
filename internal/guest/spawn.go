package guest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	maxKeepFileSize    = 32 << 20 // 32 MiB per kept file
	pendingExecTTL     = 30 * time.Second
	maxPendingExecs    = 64
	defaultKillGraceMS = 3000
)

var keepSidecars = []string{"", "-wal", "-shm", "-journal"}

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
	if cwd == "" {
		r.mu.Lock()
		cwd = r.baseCwd
		r.mu.Unlock()
	}
	res, perr := r.startHolder(ctx, StartReq{
		Session:   a.Session,
		Name:      a.Name,
		Agent:     a.Agent,
		Argv:      a.Argv,
		Env:       a.Env,
		Secrets:   a.Secrets,
		Cwd:       cwd,
		Term:      a.Term,
		Cols:      a.Cols,
		Rows:      a.Rows,
		RunHook:   a.RunHook,
		Notes:     a.Notes,
		AgentID:   a.AgentID,
		IDSource:  a.IDSource,
		WallLevel: a.WallLevel,
		ImageRef:  a.ImageRef,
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
	delete(r.holders, a.Session)
	r.mu.Unlock()
	if mh == nil {
		return
	}
	grace := time.Duration(a.GraceMS) * time.Millisecond
	if grace <= 0 {
		grace = defaultKillGraceMS * time.Millisecond
	}
	if mh.cmd != nil && mh.cmd.Process != nil {
		_ = mh.cmd.Process.Signal(syscall.SIGTERM)
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-mh.done:
	case <-timer.C:
		if mh.cmd != nil && mh.cmd.Process != nil {
			_ = mh.cmd.Process.Kill()
		}
		if mh.agentPID > 1 {
			killAgentGroup(mh.agentPID)
		}
		<-mh.done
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

func (r *runner) prepareSessionEnv(ctx context.Context, a StartReq, first bool, helperExe string) ([]string, *proto.Error) {
	if first {
		return r.prepareFirstSessionEnv(ctx, a, helperExe)
	}
	if r.opts.WallNone {
		r.mu.Lock()
		base := append([]string(nil), r.baseEnv...)
		r.mu.Unlock()
		return mergeEnvSlices(base, a.Env), nil
	}
	r.mu.Lock()
	base := append([]string(nil), r.baseEnv...)
	hasAgent := r.sshAgent != nil
	agentSock := ""
	if hasAgent {
		agentSock = r.sshAgent.Path()
	}
	r.mu.Unlock()
	agentEnv := mergeEnvSlices(base, a.Env)
	agentEnv = applyStartCaches(a, agentEnv)
	agentEnv, err := applyStartGateway(a, agentEnv)
	if err != nil {
		return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check the agent's model gateway configuration."}
	}
	agentEnv, err = applyStartCA(r.runDir, r.opts.MicroVM, a, agentEnv)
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

func (r *runner) prepareFirstSessionEnv(ctx context.Context, a StartReq, helperExe string) ([]string, *proto.Error) {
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
	if perr := r.applyFirstStartSeeds(ctx, a); perr != nil {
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
	agentEnv, err = applyStartGateway(a, agentEnv)
	if err != nil {
		return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check the agent's model gateway configuration."}
	}
	agentEnv, err = applyStartCA(r.runDir, r.opts.MicroVM, a, agentEnv)
	if err != nil {
		return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check the session CA certificate configuration."}
	}
	if r.opts.MicroVM {
		agentEnv = ensureAgentsPath(agentEnv, r.agentsBinDir())
	}
	agentEnv = withEnvVar(agentEnv, "BROWSER", BrowserHelperPath(r.runDir))
	if a.SSHAgent {
		sockPath, serr := r.ensureSSHAgent(ctx)
		if serr != nil {
			return nil, &proto.Error{Code: "start_failed", Message: serr.Error(), Hint: "Check /run permissions inside the sandbox."}
		}
		agentEnv = withEnvVar(agentEnv, "SSH_AUTH_SOCK", sockPath)
		if a.ProxyURL != "" {
			writeGuestSSHProxyConfig(envLookup(agentEnv, "HOME"), helperExe, r.opts.MicroVM)
		}
	} else {
		agentEnv = withoutEnvVar(agentEnv, "SSH_AUTH_SOCK")
	}
	if h := envLookup(agentEnv, "HOME"); h != "" {
		_ = os.Setenv("HOME", h)
	}
	base := stripSessionEnv(agentEnv)
	r.mu.Lock()
	r.baseEnv = base
	r.baseCwd = a.Cwd
	r.guestHome = envLookup(agentEnv, "HOME")
	r.workspaceGuest = a.WorkspaceGuest
	r.cacheDirs = append([]string(nil), a.CacheDirs...)
	r.keepFiles = append([]string(nil), a.Keep...)
	r.initialized = true
	r.mu.Unlock()
	r.restoreKeepFiles()
	if a.ForkFromID != "" {
		if err := r.renameForkBranches(ctx, a, agentEnv); err != nil {
			return nil, &proto.Error{Code: "start_failed", Message: err.Error(), Hint: "Check the git repository inside the forked workspace."}
		}
	}
	if r.opts.MicroVM {
		chownPathForAgent(envLookup(agentEnv, "HOME"), a.WorkspaceGuest)
	}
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

func stripSessionEnv(env []string) []string {
	hookKey := brand.Env("HOOK_SOCK") + "="
	sessKey := brand.Env("SESSION") + "="
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, hookKey) || strings.HasPrefix(kv, sessKey) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func mergeEnvSlices(base, overrides []string) []string {
	out := append([]string(nil), base...)
	for _, kv := range overrides {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		out = withEnvVar(out, k, v)
	}
	return out
}

func guestHomeDir() string {
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	return "/home/agent"
}

// restoreKeepFiles copies named [sandbox] keep files from <runDir>/keep into
// the guest home folder without following symlinks (spec 6.11).
func (r *runner) restoreKeepFiles() {
	r.mu.Lock()
	files := append([]string(nil), r.keepFiles...)
	r.mu.Unlock()
	if len(files) == 0 {
		return
	}
	keepDir := filepath.Join(r.runDir, "keep")
	srcRoot, err := os.OpenRoot(keepDir)
	if err != nil {
		return
	}
	defer srcRoot.Close()
	dstRoot, err := os.OpenRoot(guestHomeDir())
	if err != nil {
		return
	}
	defer dstRoot.Close()
	for _, rel := range files {
		clean, err := api.CheckKeepPath(rel)
		if err != nil {
			continue
		}
		for _, suffix := range keepSidecars {
			_ = copyRegularUnderRoots(srcRoot, dstRoot, clean+suffix)
		}
	}
}

// saveKeepFiles persists named [sandbox] keep files from the guest home folder
// back into <runDir>/keep on clean sandbox stop without following symlinks.
func (r *runner) saveKeepFiles() {
	r.mu.Lock()
	files := append([]string(nil), r.keepFiles...)
	r.mu.Unlock()
	if len(files) == 0 {
		return
	}
	keepDir := filepath.Join(r.runDir, "keep")
	if _, err := os.Stat(keepDir); err != nil {
		return
	}
	srcRoot, err := os.OpenRoot(guestHomeDir())
	if err != nil {
		return
	}
	defer srcRoot.Close()
	dstRoot, err := os.OpenRoot(keepDir)
	if err != nil {
		return
	}
	defer dstRoot.Close()
	for _, rel := range files {
		clean, err := api.CheckKeepPath(rel)
		if err != nil {
			continue
		}
		for _, suffix := range keepSidecars {
			_ = copyRegularUnderRoots(srcRoot, dstRoot, clean+suffix)
		}
	}
}

func copyRegularUnderRoots(srcRoot, dstRoot *os.Root, rel string) error {
	fi, err := srcRoot.Lstat(rel)
	if err != nil {
		return fmt.Errorf("stat kept file %s: %w", rel, err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxKeepFileSize {
		return nil
	}
	src, err := srcRoot.Open(rel)
	if err != nil {
		return fmt.Errorf("open kept file %s: %w", rel, err)
	}
	defer src.Close()
	if dir := path.Dir(rel); dir != "." && dir != "" {
		if err := mkdirAllRoot(dstRoot, dir); err != nil {
			return err
		}
	}
	// Refuse overwriting a symlink at the destination.
	if dfi, err := dstRoot.Lstat(rel); err == nil && !dfi.Mode().IsRegular() {
		return errors.New("destination is not a regular file")
	}
	dst, err := dstRoot.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create kept file %s: %w", rel, err)
	}
	_, copyErr := io.Copy(dst, io.LimitReader(src, maxKeepFileSize))
	closeErr := dst.Close()
	if copyErr != nil {
		return fmt.Errorf("copy kept file %s: %w", rel, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close kept file %s: %w", rel, closeErr)
	}
	return nil
}

func mkdirAllRoot(root *os.Root, dir string) error {
	parts := strings.Split(path.Clean(dir), "/")
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if cur == "" {
			cur = p
		} else {
			cur += "/" + p
		}
		if fi, err := root.Lstat(cur); err == nil {
			if !fi.IsDir() {
				return errors.New("keep parent is not a directory")
			}
			continue
		}
		if err := root.Mkdir(cur, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("mkdir %s: %w", cur, err)
		}
	}
	return nil
}
