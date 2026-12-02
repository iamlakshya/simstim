//go:build !unix

package microvm

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// SetProcessGroup applies a finite WaitDelay on non-Unix platforms.
func SetProcessGroup(cmd *exec.Cmd) {
	if cmd != nil && cmd.WaitDelay == 0 {
		cmd.WaitDelay = vmmStderrWaitDelay
	}
}

// ConfigureManagedCmd applies a finite WaitDelay on non-Unix platforms.
func ConfigureManagedCmd(cmd *exec.Cmd) {
	if cmd != nil && cmd.WaitDelay == 0 {
		cmd.WaitDelay = 250 * time.Millisecond
	}
}

// KillProcessGroup falls back to p.Kill on non-Unix platforms.
func KillProcessGroup(p *os.Process) error {
	if p == nil {
		return nil
	}
	return killProcessGroupForProcess(p.Pid, p)
}

func killProcessGroupForProcess(pid int, p *os.Process) error {
	if p == nil {
		return nil
	}
	if err := p.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("kill VMM process %d: %w. Try: inspect running VMM processes", pid, err)
	}
	return nil
}

func signalLiveProcess(pid int, p *os.Process, sig os.Signal) error {
	if p == nil {
		return nil
	}
	if err := p.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("signal VMM process %d: %w", pid, err)
	}
	return nil
}
