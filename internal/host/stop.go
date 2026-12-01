package host

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// StopResult is what a stop did.
type StopResult = api.StopResult

// stopHookTimeout bounds how long a session's stop hook may run before it is
// killed so that stop always completes. Tests shorten it.
var stopHookTimeout = 10 * time.Second

// Stop stops a session's holder and systemd user unit while keeping its
// folder, manifest, worktree and conversation state on disk for a later
// resume or restore. Stopping an already stopped session succeeds and reports
// AlreadyStopped.
func Stop(a api.StopArgs) (*StopResult, error) {
	id := a.ID
	if !validID(id) {
		return nil, UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	if err := CheckCaller(); err != nil {
		return nil, err
	}
	unlock, err := lockSession(id)
	if err != nil {
		return nil, err
	}
	locked := true
	defer func() {
		if locked {
			unlock()
		}
	}()
	m, err := LoadManifest(id)
	if err != nil {
		return nil, UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	if usesSupervisor(m) {
		primaryID := sandboxRootID(m)
		if primaryID != id {
			// Release child lock and acquire primary lock first so every
			// sandbox lifecycle operation serialises on lockSession(primaryID).
			unlock()
			locked = false
			unlockPrimary, lerr := lockSession(primaryID)
			if lerr != nil {
				return nil, lerr
			}
			defer unlockPrimary()
			m, err = LoadManifest(id)
			if err != nil {
				return nil, UserError("not_found", "no session "+id, "List sessions to find its ID.")
			}
		}
		return stopSandbox(id, m, a.KeepMemory)
	}
	if a.KeepMemory {
		return nil, UserError("keep_memory_wall",
			"keeping memory on stop needs a microvm sandbox, and "+m.Name+" runs without a wall",
			"Run "+brand.Name+" stop without --keep-memory, or start the session with --wall microvm.")
	}
	running := alive(id)
	if !running && m.Status.State == StateStopped {
		if m.Run.Unit != "" {
			stopUnit(m.Run.Unit)
			m.Run.Unit = ""
			_ = m.Save()
		}
		return &StopResult{Session: infoFrom(m, false), AlreadyStopped: true}, nil
	}
	if running {
		runStopHook(m)
	}
	stopHolder(id, m)
	// Reload the manifest: the holder saves a last time as it stops, keeping
	// any updated agent session ID or activity timestamp.
	if reloaded, err := LoadManifest(id); err == nil {
		m = reloaded
	}
	now := time.Now().UTC()
	m.Run.HolderPID = 0
	m.Run.AgentPID = 0
	m.Run.Unit = ""
	m.Run.RespawnCount = 0
	m.Guest = nil
	m.DebugUntil = nil
	m.Status = Status{
		State:  StateStopped,
		Since:  now,
		Source: "user",
		Reason: "stopped by request",
	}
	if err := m.Save(); err != nil {
		return nil, fmt.Errorf("save the manifest of session %s: %w", id, err)
	}
	if !isWalled(m) {
		RecordWatchEvent(api.WatchEvent{
			Event:   api.EventSandboxStopped,
			Session: m.ID,
			Name:    m.Name,
			Agent:   m.Agent.Kind,
			State:   StateStopped,
			Reason:  "stop",
		})
	}
	return &StopResult{Session: infoFrom(m, false)}, nil
}

// stopHook returns the stop script that may run for m, or "". When the hook is
// a repository's own .<name>/stop, it verifies the setup hash first, just as
// resumeHook does for .<name>/resume (spec 19.2).
func stopHook(m *Manifest) string {
	hook := m.StopHook
	if hook == "" || filepath.Base(filepath.Dir(hook)) != "."+brand.Name {
		return hook
	}
	hostDir := m.HostDir()
	repo, top, err := repoOf(hostDir)
	var why string
	switch {
	case err != nil:
		repo, why = hostDir, "could not find its repository: "+err.Error()
	case m.SetupHash == "":
		why = "the session kept no setup hash to check it against"
	default:
		switch s, err := readScripts(top); {
		case err != nil:
			why = "could not check it: " + err.Error()
		case s.hash != m.SetupHash || s.stop != hook:
			why = "it changed after the start"
		default:
			return hook
		}
	}
	warnSession(m.ID, "skipped the stop script of "+repo+": "+why)
	return hostHook("stop")
}

// runStopHook executes m's verified stop hook in m.HostDir() with a bounded
// timeout, killing the hook's entire process group before reaping its PID so
// backgrounded descendants cannot leak and the PGID cannot be reused before
// signalling. A failing or slow hook is logged and never blocks the stop.
func runStopHook(m *Manifest) {
	hook := stopHook(m)
	if hook == "" {
		return
	}
	cmd := exec.CommandContext(context.Background(), hook)
	cmd.Dir = m.HostDir()
	cmd.Env = append(append([]string(nil), m.Env...), stopHookVars(m)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		warnSession(m.ID, "stop hook did not start", "hook", hook, "err", err)
		return
	}
	pid := cmd.Process.Pid
	exited := make(chan bool, 1)
	go func() { exited <- waitBeforeReap(pid) }()
	timer := time.NewTimer(stopHookTimeout)
	defer timer.Stop()

	select {
	case waited := <-exited:
		if waited {
			// pid is a zombie owned by us (unreaped), so -pid cannot have been
			// recycled yet; kill any lingering background descendants first.
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			if err := cmd.Wait(); err != nil {
				warnSession(m.ID, "stop hook failed", "hook", hook, "err", err)
			}
			return
		}
		// Fallback on platforms without non-reaping wait.
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				warnSession(m.ID, "stop hook failed", "hook", hook, "err", err)
			}
		case <-timer.C:
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			<-done
			warnSession(m.ID, "stop hook timed out", "hook", hook)
		}
	case <-timer.C:
		// pid has not been reaped yet, so -pid is guaranteed to refer solely
		// to this stop hook's process group.
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		<-exited
		_ = cmd.Wait()
		warnSession(m.ID, "stop hook timed out", "hook", hook)
	}
}
