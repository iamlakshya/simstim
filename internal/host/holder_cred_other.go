//go:build !linux

package host

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"

	"github.com/iamlakshya/simstim/internal/pty"
)

// IsCgroupFDUnsupported reports whether err indicates an unsupported
// CLONE_INTO_CGROUP syscall (always false off Linux).
func IsCgroupFDUnsupported(error) bool { return false }

// OpenCgroupV2FD is a no-op off Linux.
func OpenCgroupV2FD(string) (int, func()) { return -1, func() {} }

func startAgentPTY(cmd *exec.Cmd, ws *pty.Winsize, _ *guestConfig) (*os.File, *exec.Cmd, error) {
	ptmx, err := pty.StartWithSize(cmd, ws)
	if err != nil {
		return nil, nil, fmt.Errorf("start pty: %w", err)
	}
	return ptmx, cmd, nil
}

func startSSHExecPTY(cmd *exec.Cmd, ws *pty.Winsize, _ func() *exec.Cmd) (*os.File, *exec.Cmd, error) {
	ptmx, err := pty.StartWithSize(cmd, ws)
	if err != nil {
		return nil, nil, fmt.Errorf("start ssh-exec PTY: %w", err)
	}
	return ptmx, cmd, nil
}

func startSSHExecPipe(cmd *exec.Cmd, _ func() *exec.Cmd) (*exec.Cmd, io.WriteCloser, io.ReadCloser, io.ReadCloser, error) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	stdin, stdout, stderr, closeChild, err := openExecPipeTriple(cmd)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		closeChild()
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		return nil, nil, nil, nil, fmt.Errorf("start command: %w", err)
	}
	closeChild()
	return cmd, stdin, stdout, stderr, nil
}

func dropHolderPrivileges(*guestConfig) error                    { return nil }
func placeGuestAgentInCgroup(int, *guestConfig) error            { return nil }
func chownFileForHolder(string, *guestConfig)                    {}
func ensureHolderSocketPerms(string, string, *guestConfig) error { return nil }
