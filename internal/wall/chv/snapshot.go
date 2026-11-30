package chv

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
)

// PauseAndSnapshot pauses all vCPUs and writes a Cloud Hypervisor VM snapshot
// (config.json, state.json and memory-ranges) into destDir with owner-only
// 0600 file permissions (decision 0067, DX 17). If snapshotting fails after
// pausing, it attempts to resume the VM before returning the error.
func (s *Sandbox) PauseAndSnapshot(ctx context.Context, destDir string) error {
	if err := paths.EnsurePrivateDir(destDir); err != nil {
		return fmt.Errorf("prepare memory snapshot dir: %w", err)
	}
	chRemote := s.opts.Config.CHRemotePath
	apiSock := s.opts.Config.APISocket
	if err := Pause(ctx, chRemote, apiSock); err != nil {
		return err
	}
	if err := Snapshot(ctx, chRemote, apiSock, destDir); err != nil {
		rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), remoteTimeout)
		_ = Resume(rctx, chRemote, apiSock)
		rcancel()
		return err
	}
	if err := tightenSnapshotPerms(destDir); err != nil {
		return err
	}
	// Best-effort: punch filesystem holes over 4 KiB all-zero runs in
	// memory-ranges so paused snapshots and copy-on-write restores use disk
	// space proportional to live guest RAM rather than full configured size.
	_ = punchZeroHoles(filepath.Join(destDir, "memory-ranges"))
	return nil
}

// ResumeVM unpauses a paused Cloud Hypervisor VM via ch-remote resume.
func (s *Sandbox) ResumeVM(ctx context.Context) error {
	return Resume(ctx, s.opts.Config.CHRemotePath, s.opts.Config.APISocket)
}

// RedialVsock opens a fresh hybrid vsock connection to guest init after a
// snapshot restore if an initial connection is reset by the guest transport.
func (s *Sandbox) RedialVsock(ctx context.Context) (net.Conn, error) {
	conn, _, err := DialVsockRetry(ctx, s.opts.Config.VsockSocket, s.opts.VsockPort, s.opts.VsockInterval, s.done)
	return conn, err
}

// ShutdownVMM asks Cloud Hypervisor to exit cleanly without waking paused
// guest vCPUs (via `ch-remote shutdown-vmm`), falling back to Kill if needed.
func (s *Sandbox) ShutdownVMM(ctx context.Context) error {
	select {
	case <-s.done:
		return nil
	default:
	}
	if s.opts.Config.CHRemotePath != "" && s.opts.Config.APISocket != "" {
		_ = ShutdownVMM(ctx, s.opts.Config.CHRemotePath, s.opts.Config.APISocket)
	}
	timer := time.NewTimer(defaultStopGrace)
	defer timer.Stop()
	select {
	case <-s.done:
		return nil
	case <-timer.C:
		return s.Kill()
	case <-ctx.Done():
		return s.Kill()
	}
}

func tightenSnapshotPerms(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read snapshot dir %s: %w", dir, err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if err := os.Chmod(p, 0o600); err != nil {
			return fmt.Errorf("chmod snapshot file %s: %w", e.Name(), err)
		}
	}
	return nil
}

func (s *Sandbox) exitIf(exited bool) wall.Exit {
	if !exited {
		return wall.Exit{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exit
}

func startFailureDetail(stderrText string, ex wall.Exit) string {
	if line := lastNonEmptyLine(stderrText); line != "" {
		return line
	}
	if ex.Signal != "" {
		return "signal " + ex.Signal
	}
	if ex.Code != 0 {
		return fmt.Sprintf("exit code %d", ex.Code)
	}
	return ""
}
