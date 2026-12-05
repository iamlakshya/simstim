//go:build unix

package microvm

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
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
		return HintWrap(fmt.Sprintf("kill VMM process group %d", pid), err, "Inspect running VMM processes with ps.")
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
