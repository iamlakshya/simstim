//go:build unix

package microvm

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// SetProcessGroup places cmd in its own process group and sets a finite
// WaitDelay so KillProcessGroup can terminate the VMM and any helper children
// cleanly without hanging on inherited stderr pipes.
func SetProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = vmmStderrWaitDelay
	}
}

// ConfigureManagedCmd isolates cmd in its own process group, kills that group
// on context cancellation, and bounds pipe drains with WaitDelay.
func ConfigureManagedCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = 250 * time.Millisecond
	}
}

// KillProcessGroup sends SIGKILL to the process group of p, ignoring ESRCH
// when the group has already exited.
func KillProcessGroup(p *os.Process) error {
	if p == nil {
		return nil
	}
	return killProcessGroupForProcess(p.Pid, p)
}

func killProcessGroupForProcess(pid int, _ *os.Process) error {
	if pid <= 0 {
		return nil
	}
	if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("kill VMM process group %d: %w. Try: inspect running VMM processes with ps", pid, err)
	}
	return nil
}

func signalLiveProcess(pid int, p *os.Process, sig os.Signal) error {
	if sysSig, ok := sig.(syscall.Signal); ok && pid > 0 {
		if err := syscall.Kill(pid, sysSig); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("signal VMM process %d: %w", pid, err)
		}
		return nil
	}
	if p == nil {
		return nil
	}
	if err := p.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("signal VMM process %d: %w", pid, err)
	}
	return nil
}
