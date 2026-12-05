package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// StopResult is what a stop did.
type StopResult = api.StopResult

// stopHookTimeout bounds how long a session's stop hook may run before it is
// killed so that stop always completes.
const stopHookTimeout = 10 * time.Second

var (
	stopHookTimerMu sync.RWMutex
	stopHookTimerFn = defaultStopHookTimer
)

func defaultStopHookTimer() (<-chan time.Time, func() bool) {
	t := time.NewTimer(stopHookTimeout)
	return t.C, t.Stop
}

func startStopHookTimer() (<-chan time.Time, func() bool) {
	stopHookTimerMu.RLock()
	fn := stopHookTimerFn
	stopHookTimerMu.RUnlock()
	return fn()
}

// setStopHookTimerForTest replaces the timer factory used by runStopHook in
// tests and returns a cleanup function that restores the previous factory.
func setStopHookTimerForTest(fn func() (<-chan time.Time, func() bool)) func() {
	stopHookTimerMu.Lock()
	old := stopHookTimerFn
	if fn == nil {
		stopHookTimerFn = defaultStopHookTimer
	} else {
		stopHookTimerFn = fn
	}
	stopHookTimerMu.Unlock()
	return func() {
		stopHookTimerMu.Lock()
		stopHookTimerFn = old
		stopHookTimerMu.Unlock()
	}
}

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
	return stopUnwalledSession(id, m, a.KeepMemory)
}

func stopUnwalledSession(id string, m *Manifest, keepMemory bool) (*StopResult, error) {
	if keepMemory {
		return nil, UserError("keep_memory_wall",
			"keeping memory on stop needs a microvm sandbox, and "+m.Name+" runs without a wall",
			"Run "+brand.Name+" stop without --keep-memory, or start the session with --wall microvm.")
	}
	return stopUnwalledLocked(id, m)
}

func stopUnwalledLocked(id string, m *Manifest) (*StopResult, error) {
	running := alive(id)
	if !running && m.Status.State == StateStopped && !m.HasUnconfirmedStop() {
		if m.Run.Unit != "" {
			if err := stopUnitChecked(m.Run.Unit); err != nil {
				return nil, err
			}
			m.Run.Unit = ""
			if err := m.Save(); err != nil {
				return nil, fmt.Errorf("save the manifest of session %s: %w", id, err)
			}
		}
		return &StopResult{Session: infoFrom(m, false), AlreadyStopped: true}, nil
	}
	if running {
		runStopHook(m)
	}
	if err := stopHolderChecked(id, m); err != nil {
		return nil, err
	}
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
	m.Run.StopUnconfirmed = false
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

// stopSandbox stops a walled sandbox (whether called on its primary or any
// child session), marks every session in the sandbox stopped, and returns
// StopResult with Sessions listing every stopped session (spec 6.11).
// When keepMemory is true (microvm only, DX 17), it asks the supervisor to
// pause the VM and save its memory snapshot to disk before stopping.
func stopSandbox(requestedID string, m *Manifest, keepMemory bool) (*StopResult, error) {
	primaryID, primary, unlockOrphan, err := resolveStopSandboxPrimary(requestedID, m)
	if err != nil {
		return nil, err
	}
	if unlockOrphan != nil {
		defer unlockOrphan()
	}
	children, err := sandboxChildren(primaryID)
	if err != nil {
		return nil, err
	}
	if keepMemory {
		return stopSandboxKeepMemory(requestedID, primaryID, primary, children)
	}

	running := alive(primaryID)
	if !running && primary.Status.State == StateStopped && !primary.HasUnconfirmedStop() {
		return stopAlreadyStoppedSandbox(requestedID, primaryID, primary, children)
	}

	if running && isWallNone(primary) {
		runStopHook(primary)
	}
	stoppedBySup, serr := stopWalledHolderChecked(primaryID, primary)
	if serr != nil {
		return nil, serr
	}
	if err := RemoveMemorySnapshot(primaryID); err != nil {
		return nil, fmt.Errorf("remove saved memory snapshot for session %s: %w", primaryID, err)
	}
	all, reqInfo, err := finalizeStoppedSandbox(requestedID, primaryID, primary, children, false, "stopped by request")
	if err != nil {
		return nil, err
	}
	if !stoppedBySup {
		RecordWatchEvent(api.WatchEvent{
			Event:   api.EventSandboxStopped,
			Session: primaryID,
			Name:    all[0].Name,
			Agent:   all[0].Agent,
			State:   StateStopped,
			Reason:  "stop",
		})
	}
	return &StopResult{Session: reqInfo, Sessions: all}, nil
}

func resolveStopSandboxPrimary(requestedID string, m *Manifest) (primaryID string, primary *Manifest, unlockOrphan func(), err error) {
	primaryID = sandboxRootID(m)
	if primaryID == requestedID {
		return primaryID, m, nil, nil
	}
	primary, err = LoadManifest(primaryID)
	if err == nil {
		return primaryID, primary, nil, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", nil, nil, fmt.Errorf("load primary session %s: %w", primaryID, err)
	}
	// Orphaned child: acquire the child lock under the already-held primary
	// lock (preserving primary -> child lock order) before mutating it directly.
	unlockChild, cerr := lockSessionWait(requestedID, childLockWait)
	if cerr != nil {
		return "", nil, nil, cerr
	}
	reloaded, rerr := LoadManifest(requestedID)
	if rerr != nil {
		unlockChild()
		if errors.Is(rerr, os.ErrNotExist) {
			return "", nil, nil, UserError("not_found", "no session "+requestedID, "List sessions to find its ID.")
		}
		return "", nil, nil, fmt.Errorf("reload session %s: %w", requestedID, rerr)
	}
	return requestedID, reloaded, unlockChild, nil
}

func stopAlreadyStoppedSandbox(requestedID, primaryID string, primary *Manifest, children []*Manifest) (*StopResult, error) {
	if primary.Run.Unit != "" {
		if err := stopUnitChecked(primary.Run.Unit); err != nil {
			return nil, err
		}
		primary.Run.Unit = ""
		if err := primary.Save(); err != nil {
			return nil, fmt.Errorf("save the manifest of session %s: %w", primary.ID, err)
		}
	}
	discarded, derr := discardSavedMemoryIfPresent(primaryID, primary, children)
	if derr != nil {
		return nil, derr
	}
	reconciled, rerr := reconcileStoppedChildren(primaryID, children, false, "stopped by request")
	if rerr != nil {
		return nil, rerr
	}
	all, reqInfo := collectSandboxStopSessions(requestedID, primary, children)
	return &StopResult{
		Session:         reqInfo,
		AlreadyStopped:  !discarded && !reconciled,
		MemoryDiscarded: discarded,
		Sessions:        all,
	}, nil
}

// stopHook returns the stop script that may run for m, or "". When the hook is
// a repository's own .<name>/stop, it verifies the setup hash first, just as
// resumeHook does for .<name>/resume (spec 19.2).
func stopHook(m *Manifest) string {
	return verifyRepoHook(m, "stop", m.StopHook)
}

// verifyRepoHook returns hook when it is safe to run for m, or falls back to
// the host's own hook of the same kind. When hook is a repository's own
// .<name>/<kind> script, it re-reads the scripts at the top level of m's
// folder and checks that their setup hash and script path still match the
// session's recorded SetupHash (spec 19.2). Any other path is the user's host
// hook and is not checked.
func verifyRepoHook(m *Manifest, kind, hook string) string {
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
		case s.hash != m.SetupHash || repoScriptForKind(s, kind) != hook:
			why = "it changed after the start"
		default:
			return hook
		}
	}
	warnSession(m.ID, "skipped the "+kind+" script of "+repo+": "+why)
	return hostHook(kind)
}

func repoScriptForKind(s sessionHooks, kind string) string {
	switch kind {
	case "stop":
		return s.stop
	case "resume":
		return s.resume
	default:
		return ""
	}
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
	timeoutC, stopTimer := startStopHookTimer()
	defer stopTimer()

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
		case <-timeoutC:
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			<-done
			warnSession(m.ID, "stop hook timed out", "hook", hook)
		}
	case <-timeoutC:
		// pid has not been reaped yet, so -pid is guaranteed to refer solely
		// to this stop hook's process group.
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		<-exited
		_ = cmd.Wait()
		warnSession(m.ID, "stop hook timed out", "hook", hook)
	}
}
