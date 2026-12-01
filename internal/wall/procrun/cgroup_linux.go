//go:build linux

package procrun

import (
	"fmt"
	"os/exec"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/wall"
)

// StartWithCgroup starts a command built by newCmd, attempting direct
// CLONE_INTO_CGROUP first and falling back to Start + cg.AddPID when the
// kernel rejects CLONE_INTO_CGROUP. The cgroup directory fd is always closed
// before returning.
func StartWithCgroup(label string, newCmd func(useCgroup bool) *exec.Cmd, cg *wall.ChildCgroup) (*exec.Cmd, *wall.ChildCgroup, error) {
	cmd := newCmd(true)
	err := cmd.Start()
	if err != nil && cg != nil && cmd.SysProcAttr != nil && cmd.SysProcAttr.UseCgroupFD {
		cg.CloseFD()
		cmd = newCmd(false)
		err = cmd.Start()
		if err == nil {
			if addErr := cg.AddPID(cmd.Process.Pid); addErr != nil {
				_ = cg.Remove()
				cg = nil
			}
		}
	}
	if cg != nil {
		cg.CloseFD()
	}
	if err != nil {
		return nil, cg, fmt.Errorf("start %s: %w", label, err)
	}
	return cmd, cg, nil
}

// waitUnreaped blocks until pid becomes waitable without reaping it so the
// kernel keeps the PID reserved until cmd.Wait() runs after ProcessGuard
// invalidates the PID.
func waitUnreaped(pid int) {
	var siginfo [128]byte
	for {
		//nolint:gosec // G103: Linux waitid(2) takes a pointer to siginfo_t.
		_, _, errno := unix.Syscall6(
			unix.SYS_WAITID,
			unix.P_PID,
			uintptr(pid),
			uintptr(unsafe.Pointer(&siginfo[0])),
			unix.WEXITED|unix.WNOWAIT,
			0,
			0,
		)
		if errno == unix.EINTR {
			continue
		}
		return
	}
}
