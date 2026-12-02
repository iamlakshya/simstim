package supervisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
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

// Test hooks for stoppedSandbox.close timeouts.
var (
	stoppedCloseStopTimeoutForTest time.Duration
	stoppedCloseWaitTimeoutForTest time.Duration
)

type stoppedSandbox struct {
	primary *host.Manifest
	sb      Sandbox
	link    *link.Session
	tmpDir  string
	unlock  func()
}

func (ss *stoppedSandbox) Close() {
	if err := ss.close(); err != nil && ss.primary != nil {
		if aud, aerr := openAuditLog(paths.AuditLog(ss.primary.ID)); aerr == nil {
			aud.Record(AuditEntry{
				Event:   "stopped_sandbox_cleanup_failed",
				Session: ss.primary.ID,
				Detail:  api.CleanText(err.Error(), maxDetailRunes),
			})
			_ = aud.Close()
		}
	}
}

func (ss *stoppedSandbox) close() error {
	if ss == nil {
		return nil
	}
	if ss.unlock != nil {
		defer ss.unlock()
	}
	if ss.link != nil {
		_ = ss.link.Close()
	}
	var cleanupErr error
	terminated := true
	if ss.sb != nil {
		stopTimeout := 3 * time.Second
		if stoppedCloseStopTimeoutForTest > 0 {
			stopTimeout = stoppedCloseStopTimeoutForTest
		}
		waitTimeout := 5 * time.Second
		if stoppedCloseWaitTimeoutForTest > 0 {
			waitTimeout = stoppedCloseWaitTimeoutForTest
		}
		terminated, cleanupErr = stopAndWaitSandbox(ss.sb, stopTimeout, waitTimeout)
	}
	// Preserve ss.tmpDir when termination cannot be confirmed so live sandbox
	// recovery state is not deleted while the process may still be running.
	if terminated && ss.tmpDir != "" {
		_ = os.RemoveAll(ss.tmpDir)
	}
	return cleanupErr
}

func stopAndWaitSandbox(sb Sandbox, stopTimeout, waitTimeout time.Duration) (bool, error) {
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

	destroyErr := sb.Destroy()
	if !terminated && destroyErr == nil {
		terminated = waitWithTimeout(waitDone, min(waitTimeout, 200*time.Millisecond))
	}
	if !terminated {
		if joined := errors.Join(stopErr, killErr, destroyErr); joined != nil {
			return false, fmt.Errorf("temporary stopped sandbox did not exit within %s: %w. Try: check host doctor and running sandbox processes", waitTimeout, joined)
		}
		return false, fmt.Errorf("temporary stopped sandbox did not exit within %s. Try: check host doctor and running sandbox processes", waitTimeout)
	}
	return true, nil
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
		_ = sb.Destroy()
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
