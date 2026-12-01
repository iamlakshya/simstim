package firecracker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

const (
	// SnapshotStateFile is the Firecracker VM state filename inside a snapshot directory.
	SnapshotStateFile = "vmstate"
	// SnapshotMemoryFile is the Firecracker guest RAM filename inside a snapshot directory.
	SnapshotMemoryFile = "mem"
	snapshotAPITimeout = 60 * time.Second
)

// PauseVM sends PATCH /vm {"state":"Paused"} to freeze all vCPUs.
func (c *Client) PauseVM(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPatch, "/vm", map[string]string{"state": "Paused"}, 5*time.Second)
}

// ResumeVM sends PATCH /vm {"state":"Resumed"} to unfreeze a paused VM.
func (c *Client) ResumeVM(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPatch, "/vm", map[string]string{"state": "Resumed"}, 5*time.Second)
}

// CreateSnapshot sends PUT /snapshot/create to dump a paused VM's state and memory.
func (c *Client) CreateSnapshot(ctx context.Context, snapPath, memPath string) error {
	if err := microvm.CheckSafePath("snapshot state", snapPath); err != nil {
		return err
	}
	if err := microvm.CheckSafePath("snapshot memory", memPath); err != nil {
		return err
	}
	body := map[string]string{
		"snapshot_type": "Full",
		"snapshot_path": snapPath,
		"mem_file_path": memPath,
	}
	return c.doJSON(ctx, http.MethodPut, "/snapshot/create", body, snapshotAPITimeout)
}

// LoadSnapshot sends PUT /snapshot/load to restore a Firecracker VM snapshot
// from snapPath and memPath, optionally resuming vCPUs immediately.
func (c *Client) LoadSnapshot(ctx context.Context, snapPath, memPath string, resume bool) error {
	if err := microvm.CheckSafePath("snapshot state", snapPath); err != nil {
		return err
	}
	if err := microvm.CheckSafePath("snapshot memory", memPath); err != nil {
		return err
	}
	body := map[string]any{
		"snapshot_path": snapPath,
		"mem_backend": map[string]string{
			"backend_type": "File",
			"backend_path": memPath,
		},
		"resume_vm": resume,
	}
	return c.doJSON(ctx, http.MethodPut, "/snapshot/load", body, snapshotAPITimeout)
}

// PauseAndSnapshot pauses all vCPUs and writes a Firecracker snapshot (vmstate
// and mem) into destDir with owner-only 0600 file permissions (decision 0067,
// DX 17). If snapshot creation or permission tightening fails after pausing, it
// attempts to resume the VM before returning the error and joins any rollback
// resume error onto the returned error.
func (s *Sandbox) PauseAndSnapshot(ctx context.Context, destDir string) (err error) {
	if err := paths.EnsurePrivateDir(destDir); err != nil {
		return fmt.Errorf("prepare memory snapshot dir: %w", err)
	}
	cl := NewClient(s.opts.Config.APISocket, s.opts.Config.Transport)
	if err := cl.PauseVM(ctx); err != nil {
		return err
	}
	completed := false
	defer func() {
		if !completed {
			rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			if rerr := cl.ResumeVM(rctx); rerr != nil {
				err = errors.Join(err, fmt.Errorf("rollback resume VM: %w", rerr))
			}
			rcancel()
		}
	}()
	snapPath := filepath.Join(destDir, SnapshotStateFile)
	memPath := filepath.Join(destDir, SnapshotMemoryFile)
	if err := cl.CreateSnapshot(ctx, snapPath, memPath); err != nil {
		return err
	}
	for _, p := range []string{snapPath, memPath} {
		if err := os.Chmod(p, 0o600); err != nil {
			return fmt.Errorf("chmod snapshot file %s: %w", filepath.Base(p), err)
		}
	}
	completed = true
	return nil
}

// ResumeVM unpauses a paused Firecracker VM over its API socket.
func (s *Sandbox) ResumeVM(ctx context.Context) error {
	cl := NewClient(s.opts.Config.APISocket, s.opts.Config.Transport)
	return cl.ResumeVM(ctx)
}

// ShutdownVMM terminates the paused Firecracker process without waking vCPUs.
func (s *Sandbox) ShutdownVMM(_ context.Context) error {
	return s.Kill()
}

// RedialVsock opens a fresh hybrid vsock connection to guest init after a
// snapshot restore. Firecracker emits VIRTIO_VSOCK_EVENT_TRANSPORT_RESET when
// resuming a snapshot, which can drop the first connection opened right after
// PUT /snapshot/load.
func (s *Sandbox) RedialVsock(ctx context.Context) (net.Conn, error) {
	conn, _, err := microvm.DialVsockRetry(ctx, s.opts.Config.VsockSocket, s.opts.VsockPort, s.opts.VsockInterval, s.proc.Done())
	return conn, err
}

func (s *Sandbox) prepareStartFiles(ctx context.Context, cfg VMConfig, restoring bool) ([]string, error) {
	if cfg.SessionDiskPath != "" {
		if restoring {
			if _, err := os.Stat(cfg.SessionDiskPath); err != nil {
				return nil, fmt.Errorf("sandbox_boot: session disk missing for memory restore: %w. Try: discard saved memory with stop and resume cold", err)
			}
		} else if _, err := microvm.EnsureSessionDisk(ctx, cfg.SessionDiskPath, s.opts.SessionDiskBytes, s.opts.MkfsExt4Path); err != nil {
			return nil, err
		}
	}
	for _, p := range []string{cfg.APISocket, cfg.VsockSocket} {
		if err := paths.EnsurePrivateDir(filepath.Dir(p)); err != nil {
			return nil, fmt.Errorf("prepare VMM socket directory: %w", err)
		}
		_ = os.Remove(p)
	}
	if restoring {
		return BuildRestoreArgv(cfg)
	}
	if err := paths.EnsurePrivateDir(filepath.Dir(cfg.ConfigPath)); err != nil {
		return nil, fmt.Errorf("prepare firecracker config directory: %w", err)
	}
	rawCfg, err := MarshalVmmConfig(cfg)
	if err != nil {
		return nil, err
	}
	if err := wall.WriteFileAtomic(cfg.ConfigPath, rawCfg, 0o600); err != nil {
		return nil, fmt.Errorf("write firecracker config %s: %w", cfg.ConfigPath, err)
	}
	return BuildArgv(cfg)
}

func (s *Sandbox) loadSnapshot(ctx context.Context, cfg VMConfig) error {
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	var dialer net.Dialer
	for {
		dctx, dcancel := context.WithTimeout(ctx, 200*time.Millisecond)
		conn, err := dialer.DialContext(dctx, "unix", cfg.APISocket)
		dcancel()
		if err == nil {
			_ = conn.Close()
			break
		}
		select {
		case <-s.proc.Done():
			return errors.New("firecracker exited before opening its API socket")
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for Firecracker API socket: %w", ctx.Err())
		case <-ticker.C:
		}
	}
	cl := NewClient(cfg.APISocket, cfg.Transport)
	snapPath := filepath.Join(cfg.RestoreDir, SnapshotStateFile)
	memPath := filepath.Join(cfg.RestoreDir, SnapshotMemoryFile)
	return cl.LoadSnapshot(ctx, snapPath, memPath, true)
}
