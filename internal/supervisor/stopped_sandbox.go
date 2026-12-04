package supervisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/gvisor"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

// BundleSandboxFactory overrides how stopped walled operations (pull-bundle and
// stopped SFTP) construct a temporary sandbox for a stopped walled session. Nil
// uses the session's recorded wall driver. Tests set this to inject an
// in-process sandbox.
var BundleSandboxFactory func(m *host.Manifest, tmpDir string) (Sandbox, error)

// Test hooks for stoppedSandbox.close timeouts and retry intervals.
var (
	stoppedCloseStopTimeoutForTest     time.Duration
	stoppedCloseWaitTimeoutForTest     time.Duration
	stoppedCleanupRetryIntervalForTest time.Duration
)

// SetStoppedCleanupTimeoutsForTest overrides stoppedSandbox close and deferred
// retry timeouts in tests and returns a cleanup function that restores them.
func SetStoppedCleanupTimeoutsForTest(stopTimeout, waitTimeout, retryInterval time.Duration) func() {
	origStop := stoppedCloseStopTimeoutForTest
	origWait := stoppedCloseWaitTimeoutForTest
	origRetry := stoppedCleanupRetryIntervalForTest
	stoppedCloseStopTimeoutForTest = stopTimeout
	stoppedCloseWaitTimeoutForTest = waitTimeout
	stoppedCleanupRetryIntervalForTest = retryInterval
	return func() {
		stoppedCloseStopTimeoutForTest = origStop
		stoppedCloseWaitTimeoutForTest = origWait
		stoppedCleanupRetryIntervalForTest = origRetry
	}
}

// stoppedCleanupTracker owns deferred cleanup for temporary stopped sandboxes
// whose Wait did not confirm exit before Close returned. Each handed-off entry
// retains the session lock and retries Kill until Wait returns, then runs
// Destroy, removes tmpDir only if Destroy succeeded, and finally releases the
// session lock.
type stoppedCleanupTracker struct {
	wg sync.WaitGroup
}

var stoppedCleanups stoppedCleanupTracker

// WaitPendingCleanups blocks until any deferred unconfirmed-sandbox cleanup
// goroutines have observed sandbox exit, run Destroy, removed temporary
// directories, and released retained session locks. Host helper entry points
// call this before process exit so deferred cleanup and flock ownership are
// not terminated prematurely while a sandbox may still be running.
func WaitPendingCleanups() {
	stoppedCleanups.wg.Wait()
}

func (t *stoppedCleanupTracker) handoff(primaryID string, sb Sandbox, waitDone <-chan struct{}, tmpDir string, unlock func()) {
	handoffCleanup(t, primaryID, sb, waitDone, tmpDir, unlock, "stopped_sandbox_cleanup_failed", "destroy temporary stopped sandbox after late exit")
}

func (t *stoppedCleanupTracker) handoffExit(sessionID string, sb Sandbox, sbExit <-chan Exit) {
	handoffCleanup(t, sessionID, sb, sbExit, "", nil, "stop_cleanup_failed", "destroy paused sandbox after late exit")
}

func handoffCleanup[T any](t *stoppedCleanupTracker, primaryID string, sb Sandbox, waitCh <-chan T, tmpDir string, unlock func(), auditEvent, auditPrefix string) {
	interval := stoppedCleanupRetryIntervalForTest
	if interval <= 0 {
		interval = time.Second
	}
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		if unlock != nil {
			defer unlock()
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-waitCh:
				destroyErr := sb.Destroy()
				if destroyErr == nil && tmpDir != "" {
					_ = os.RemoveAll(tmpDir)
				}
				if destroyErr != nil && primaryID != "" {
					recordStoppedCleanupAudit(primaryID, auditEvent,
						fmt.Sprintf("%s: %v", auditPrefix, destroyErr))
				}
				return
			case <-ticker.C:
				_ = sb.Kill()
			}
		}
	}()
}

func recordStoppedCleanupAudit(primaryID, event, detail string) {
	if primaryID == "" {
		return
	}
	if aud, aerr := openAuditLog(paths.AuditLog(primaryID)); aerr == nil {
		aud.Record(AuditEntry{
			Event:   event,
			Session: primaryID,
			Detail:  api.CleanText(detail, maxDetailRunes),
		})
		_ = aud.Close()
	}
}

type stoppedSandbox struct {
	primary *host.Manifest
	sb      Sandbox
	link    *link.Session
	tmpDir  string
	unlock  func()
}

func (ss *stoppedSandbox) Close() {
	if err := ss.close(); err != nil && ss.primary != nil {
		recordStoppedCleanupAudit(ss.primary.ID, "stopped_sandbox_cleanup_failed", err.Error())
	}
}

func (ss *stoppedSandbox) close() error {
	if ss == nil {
		return nil
	}
	unlock := ss.unlock
	ss.unlock = nil
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	if ss.link != nil {
		_ = ss.link.Close()
	}
	var cleanupErr error
	terminated := true
	var waitDone <-chan struct{}
	if ss.sb != nil {
		stopTimeout := 3 * time.Second
		if stoppedCloseStopTimeoutForTest > 0 {
			stopTimeout = stoppedCloseStopTimeoutForTest
		}
		waitTimeout := 5 * time.Second
		if stoppedCloseWaitTimeoutForTest > 0 {
			waitTimeout = stoppedCloseWaitTimeoutForTest
		}
		terminated, waitDone, cleanupErr = stopAndWaitSandbox(ss.sb, stopTimeout, waitTimeout)
	}
	if !terminated {
		// Retain ownership, tmpDir and session lock exclusion until Wait
		// confirms exit; the retry owner will Destroy, remove tmpDir and
		// release unlock once the process exits.
		primaryID := ""
		if ss.primary != nil {
			primaryID = ss.primary.ID
		}
		handoffUnlock := unlock
		unlock = nil
		stoppedCleanups.handoff(primaryID, ss.sb, waitDone, ss.tmpDir, handoffUnlock)
		return cleanupErr
	}
	// Remove ss.tmpDir only when termination is confirmed and Destroy succeeded.
	if cleanupErr == nil && ss.tmpDir != "" {
		_ = os.RemoveAll(ss.tmpDir)
	}
	return cleanupErr
}

func stopAndWaitSandbox(sb Sandbox, stopTimeout, waitTimeout time.Duration) (bool, <-chan struct{}, error) {
	stopCtx, stopCancel := context.WithTimeout(context.Background(), stopTimeout)
	stopErr := sb.Stop(stopCtx, min(2*time.Second, stopTimeout))
	stopCancel()

	var killErr error
	if stopErr != nil {
		killErr = sb.Kill()
	}

	waitDone := make(chan struct{})
	go func() {
		_ = sb.Wait()
		close(waitDone)
	}()

	terminated := waitWithTimeout(waitDone, waitTimeout)
	if !terminated && stopErr == nil {
		killErr = sb.Kill()
		terminated = waitWithTimeout(waitDone, min(waitTimeout, time.Second))
	}
	if !terminated {
		if joined := errors.Join(stopErr, killErr); joined != nil {
			return false, waitDone, fmt.Errorf("temporary stopped sandbox did not exit within %s: %w. Try: Check host doctor and running sandbox processes", waitTimeout, joined)
		}
		return false, waitDone, fmt.Errorf("temporary stopped sandbox did not exit within %s. Try: Check host doctor and running sandbox processes", waitTimeout)
	}
	if destroyErr := sb.Destroy(); destroyErr != nil {
		return true, nil, fmt.Errorf("destroy temporary stopped sandbox: %w. Try: Check host doctor and running sandbox processes", destroyErr)
	}
	return true, nil, nil
}

func waitWithTimeout(done <-chan struct{}, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func sandboxRootID(m *host.Manifest) string {
	if m == nil {
		return ""
	}
	if m.SandboxOf != "" {
		return m.SandboxOf
	}
	return m.ID
}

func isWalledSandboxManifest(m *host.Manifest) bool {
	if m == nil || m.Wall == nil {
		return false
	}
	if m.Wall.Driver == api.LevelNone {
		return false
	}
	if m.Wall.Driver == "" && (m.Wall.Level == "" || m.Wall.Level == api.LevelNone) {
		return false
	}
	return true
}

// openStoppedSandbox locks the primary session for m, reloads its manifest,
// verifies the sandbox is walled, stopped, and has no saved memory snapshot,
// and boots a temporary no-agent, no-network, no-secrets sandbox.
func openStoppedSandbox(m *host.Manifest, tmpPrefix, opDesc string) (*stoppedSandbox, *proto.Error) {
	if m == nil || (!isWalledSandboxManifest(m) && m.SandboxOf == "") {
		return nil, &proto.Error{Code: "bad_request", Message: "session is not walled", Hint: "Connect to an unwalled session directly."}
	}
	rootID := sandboxRootID(m)
	if !api.ValidSessionID(rootID) {
		return nil, &proto.Error{Code: "not_found", Message: "no session " + rootID, Hint: "List sessions with ls."}
	}
	unlock, err := host.LockSessionWait(rootID, 5*time.Second)
	if err != nil {
		return nil, &proto.Error{Code: "busy", Message: err.Error(), Hint: "Wait a moment and try again."}
	}
	primary, err := host.LoadManifest(rootID)
	if err != nil {
		unlock()
		return nil, &proto.Error{Code: "not_found", Message: "no session " + rootID, Hint: "List sessions with ls."}
	}
	if !isWalledSandboxManifest(primary) {
		unlock()
		return nil, &proto.Error{Code: "bad_request", Message: "session is not walled", Hint: "Connect to an unwalled session directly."}
	}
	ss, perr := bootStoppedSandboxLocked(primary, tmpPrefix, opDesc)
	if perr != nil {
		unlock()
		return nil, perr
	}
	ss.unlock = unlock
	return ss, nil
}

// bootStoppedSandboxLocked probes the primary socket, enforces the saved-memory
// guard, and boots a temporary sandbox for primary. Caller holds primary's
// session lock and has validated isWalledSandboxManifest(primary).
func bootStoppedSandboxLocked(primary *host.Manifest, tmpPrefix, opDesc string) (*stoppedSandbox, *proto.Error) {
	probeCtx, probeCancel := context.WithTimeout(context.Background(), time.Second)
	probeConn, derr := (&net.Dialer{Timeout: time.Second}).DialContext(probeCtx, "unix", paths.Socket(primary.ID))
	probeCancel()
	if derr == nil {
		_ = probeConn.Close()
		return nil, &proto.Error{
			Code:    "busy",
			Message: fmt.Sprintf("session %s is already running", primary.Name),
			Hint:    "Run the command again.",
		}
	}
	if primary.HasUnconfirmedStop() {
		return nil, host.UnconfirmedStopError(primary, opDesc+" its stopped disk")
	}
	if isMicroVMDriver(primary.Wall.Driver) && (primary.Wall.MemoryKept || host.HasMemorySnapshot(primary.ID)) {
		return nil, &proto.Error{
			Code:    "memory_kept",
			Message: fmt.Sprintf("session %s has saved memory; cannot %s its stopped disk without waking it", primary.Name, opDesc),
			Hint:    "Resume the session first, or discard saved memory with plain stop before accessing a stopped session.",
		}
	}
	if err := paths.EnsurePrivateDir(paths.RuntimeDir()); err != nil {
		return nil, &proto.Error{Code: "sandbox_boot", Message: "could not prepare runtime dir: " + err.Error(), Hint: "Check host doctor and try again."}
	}
	tmpDir, err := os.MkdirTemp(paths.RuntimeDir(), tmpPrefix)
	if err != nil {
		return nil, &proto.Error{Code: "sandbox_boot", Message: "could not create temp sandbox folder: " + err.Error(), Hint: "Check host doctor and try again."}
	}

	sb, err := buildBundleSandbox(primary, tmpDir)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		var pe *proto.Error
		if errors.As(err, &pe) && pe != nil {
			return nil, pe
		}
		return nil, &proto.Error{Code: "sandbox_boot", Message: err.Error(), Hint: "Check host doctor and try again."}
	}

	bootTimeout := 20 * time.Second
	if isMicroVMDriver(primary.Wall.Driver) {
		bootTimeout = microvm.DefaultBootTimeout
	}
	bootCtx, bootCancel := context.WithTimeout(context.Background(), bootTimeout)
	conn, err := sb.Start(bootCtx)
	bootCancel()
	if err != nil {
		if derr := sb.Destroy(); derr != nil {
			return nil, &proto.Error{
				Code:    "sandbox_boot",
				Message: fmt.Sprintf("could not start temporary sandbox: %v (cleanup failed, preserved %s: %v)", err, tmpDir, derr),
				Hint:    "Check host doctor and try again.",
			}
		}
		_ = os.RemoveAll(tmpDir)
		return nil, &proto.Error{Code: "sandbox_boot", Message: "could not start temporary sandbox: " + err.Error(), Hint: "Check host doctor and try again."}
	}

	return &stoppedSandbox{
		primary: primary,
		sb:      sb,
		link:    link.New(conn, link.Supervisor, link.Options{}),
		tmpDir:  tmpDir,
	}, nil
}

func buildBundleSandbox(m *host.Manifest, tmpDir string) (Sandbox, error) {
	if BundleSandboxFactory != nil {
		return BundleSandboxFactory(m, tmpDir)
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locate host helper: %w", err)
	}
	switch m.Wall.Driver {
	case "process":
		return newBundleProcessSandbox(m, exe)
	case "gvisor":
		return newBundleGVisorSandbox(m, exe, tmpDir)
	case chv.DriverName, firecracker.DriverName, nitro.DriverName:
		return NewMicroVMSandbox(m.ID, exe, m)
	case "plain":
		return NewPlainSandbox(m.ID, exe, filepath.Join(tmpDir, "guest")), nil
	default:
		return nil, host.UserError("wall_unavailable",
			fmt.Sprintf("wall driver %q does not support stopped sandbox access", m.Wall.Driver),
			"Start the session or use a supported wall driver.")
	}
}

func stoppedWorkspacePaths(m *host.Manifest) (wsHost, wsGuest string) {
	wsHost = m.HostDir()
	wsGuest = wall.WorkspaceGuestPath(wsHost)
	if m.Wall != nil && m.Wall.WorkspaceGuest != "" {
		wsGuest = m.Wall.WorkspaceGuest
	}
	return wsHost, wsGuest
}

func buildStoppedWallCommonSpec(m *host.Manifest) (wallCommonSpec, error) {
	common, err := buildWallCommonSpec(m.ID, m)
	if err != nil {
		return wallCommonSpec{}, err
	}
	applyStoppedCommonOverrides(&common, m)
	return common, nil
}

func applyStoppedCommonOverrides(common *wallCommonSpec, m *host.Manifest) {
	wsHost, wsGuest := stoppedWorkspacePaths(m)
	common.workspaceHost = wsHost
	common.workspaceGuest = wsGuest
	common.shareNet = false
	common.extraEnv = nil
	common.seedStageHost = ""
	if len(common.stateDirs) > 0 {
		existing := make([]string, 0, len(common.stateDirs))
		for _, rel := range common.stateDirs {
			if st, err := os.Stat(filepath.Join(common.stateHost, filepath.FromSlash(rel))); err == nil && st.IsDir() {
				existing = append(existing, rel)
			}
		}
		common.stateDirs = existing
	}
}

func newBundleProcessSandbox(m *host.Manifest, helperExe string) (Sandbox, error) {
	common, err := buildStoppedWallCommonSpec(m)
	if err != nil {
		return nil, err
	}
	return process.NewSandbox(processSpecFromCommon(m.ID, helperExe, common)), nil
}

func newBundleGVisorSandbox(m *host.Manifest, helperExe, tmpDir string) (Sandbox, error) {
	common, err := buildStoppedWallCommonSpec(m)
	if err != nil {
		return nil, err
	}
	spec := gvisorSpecFromCommon(m.ID, helperExe, common)
	spec.SessionDir = tmpDir
	return gvisor.NewSandbox(spec), nil
}
