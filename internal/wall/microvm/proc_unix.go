//go:build unix

package microvm

import (
	"os"
	"os/exec"
	"syscall"
)

// SetProcessGroup places cmd in its own process group so KillProcessGroup can
// terminate the VMM and any helper children cleanly.
func SetProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// KillProcessGroup sends SIGKILL to the process group of p.
func KillProcessGroup(p *os.Process) {
	if p != nil {
		_ = syscall.Kill(-p.Pid, syscall.SIGKILL)
	}
}
