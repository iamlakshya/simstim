package chv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

const (
	remoteTimeout          = 5 * time.Second
	snapshotTimeout        = 60 * time.Second
	maxCHRemoteStdoutBytes = 64 << 10
	maxCHRemoteStderrBytes = 16 << 10
)

// VMInfo is the subset of `ch-remote info` JSON we read (spec 20.3).
type VMInfo struct {
	State string `json:"state"`
}

// PowerButton presses the virtual ACPI power button on the VM listening at
// apiSocket using the shipped ch-remote CLI (reuse.md part A, spec 20.3).
func PowerButton(ctx context.Context, chRemoteBin, apiSocket string) error {
	_, err := runCHRemote(ctx, chRemoteBin, apiSocket, "power-button")
	return err
}

// Shutdown asks the VMM to shut down the VM via ch-remote.
func Shutdown(ctx context.Context, chRemoteBin, apiSocket string) error {
	_, err := runCHRemote(ctx, chRemoteBin, apiSocket, "shutdown")
	return err
}

// ShutdownVMM asks Cloud Hypervisor to exit cleanly via `ch-remote shutdown-vmm`.
func ShutdownVMM(ctx context.Context, chRemoteBin, apiSocket string) error {
	_, err := runCHRemote(ctx, chRemoteBin, apiSocket, "shutdown-vmm")
	return err
}

// Pause freezes all vCPUs of the VM via `ch-remote pause`.
func Pause(ctx context.Context, chRemoteBin, apiSocket string) error {
	_, err := runCHRemote(ctx, chRemoteBin, apiSocket, "pause")
	return err
}

// Resume unfreezes a paused VM via `ch-remote resume`.
func Resume(ctx context.Context, chRemoteBin, apiSocket string) error {
	_, err := runCHRemote(ctx, chRemoteBin, apiSocket, "resume")
	return err
}

// Snapshot writes a paused VM's configuration, device state and guest memory
// to destDir via `ch-remote snapshot file://<destDir>` (decision 0067, DX 17).
func Snapshot(ctx context.Context, chRemoteBin, apiSocket, destDir string) error {
	if err := microvm.CheckSafePath("snapshot directory", destDir); err != nil {
		return err
	}
	_, err := runCHRemoteTimeout(ctx, snapshotTimeout, chRemoteBin, apiSocket, "snapshot", "file://"+destDir)
	return err
}

// Info queries VM state through `ch-remote --api-socket <sock> info`.
func Info(ctx context.Context, chRemoteBin, apiSocket string) (VMInfo, error) {
	out, err := runCHRemote(ctx, chRemoteBin, apiSocket, "info")
	if err != nil {
		return VMInfo{}, err
	}
	var info VMInfo
	if err := json.Unmarshal(out, &info); err != nil {
		return VMInfo{}, fmt.Errorf("decode ch-remote info output: %w. Try: check ch-remote version matches Cloud Hypervisor v%s", err, PinnedVMMVersion)
	}
	return info, nil
}

func runCHRemote(ctx context.Context, chRemoteBin, apiSocket string, subargs ...string) ([]byte, error) {
	return runCHRemoteTimeout(ctx, remoteTimeout, chRemoteBin, apiSocket, subargs...)
}

func runCHRemoteTimeout(ctx context.Context, timeout time.Duration, chRemoteBin, apiSocket string, subargs ...string) ([]byte, error) {
	if chRemoteBin == "" {
		return nil, fmt.Errorf("ch-remote path is empty. Try: install the pinned Cloud Hypervisor v%s runtime", PinnedVMMVersion)
	}
	if apiSocket == "" {
		return nil, errors.New("VMM API socket path is empty. Try: start the microvm first")
	}
	if len(subargs) == 0 {
		return nil, errors.New("ch-remote subcommand is empty. Try: pass a ch-remote command")
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	argv := make([]string, 0, 2+len(subargs))
	argv = append(argv, "--api-socket", apiSocket)
	argv = append(argv, subargs...)
	cmd := exec.CommandContext(tctx, chRemoteBin, argv...)
	stdout := &limitedBuffer{limit: maxCHRemoteStdoutBytes}
	stderr := microvm.NewTailBuffer(maxCHRemoteStderrBytes)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	subcmd := subargs[0]
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(stdout.buf.String())
		}
		if detail != "" {
			return nil, fmt.Errorf("ch-remote %s (%s): %w. Try: check the session's supervisor log", subcmd, detail, err)
		}
		return nil, fmt.Errorf("ch-remote %s: %w. Try: check the session's supervisor log", subcmd, err)
	}
	if stdout.overflow {
		return nil, fmt.Errorf("ch-remote %s output exceeded %d-byte cap. Try: check the Cloud Hypervisor VMM state", subcmd, maxCHRemoteStdoutBytes)
	}
	return stdout.buf.Bytes(), nil
}

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:rem])
			b.overflow = true
		}
	} else if len(p) > 0 {
		b.overflow = true
	}
	return len(p), nil
}
