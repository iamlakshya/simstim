//go:build unix

package procrun

import (
	"os/exec"
	"syscall"
)

// killOwnedProcessGroup terminates any surviving descendants in pid's process
// group after pid itself has exited (while pid is still unreaped, so -pid
// cannot be recycled) whenever cmd created its own process group via Setpgid
// or Setsid.
func killOwnedProcessGroup(cmd *exec.Cmd, pid int) {
	if cmd == nil || cmd.SysProcAttr == nil || (!cmd.SysProcAttr.Setpgid && !cmd.SysProcAttr.Setsid) {
		return
	}
	if pid <= 1 || pid == syscall.Getpgrp() {
		return
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}
