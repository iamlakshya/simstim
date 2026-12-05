//go:build darwin

package client

import (
	"errors"

	"golang.org/x/sys/unix"
)

// Darwin <sys/proc.h> process state and exit flag constants for
// unix.ExternProc (KinfoProc.Proc).
const (
	darwinSZOMB  = 5
	darwinPWEXIT = 0x00002000
)

// ownedProcessGroupDoneOnEPERM reports whether an EPERM returned by
// kill(-pid, SIGKILL) on macOS comes from a process group with no live
// members left. On XNU, kill(-pgid, SIGKILL) returns EPERM (not ESRCH) when
// every remaining member in the group is already a zombie or exiting, such as
// the unreaped leader left by waitOwnedPIDUnreaped.
//
// Probing kern.proc.pgrp confirms that no live member remains before treating
// EPERM as os.ErrProcessDone. Any live member (such as a process owned by
// another user) or any unexpected sysctl error returns false so a real EPERM
// is still surfaced.
func ownedProcessGroupDoneOnEPERM(pid int) bool {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.pgrp", pid)
	if err != nil {
		return errors.Is(err, unix.ESRCH)
	}
	return darwinProcsAllDeadOrExiting(procs)
}

func darwinProcsAllDeadOrExiting(procs []unix.KinfoProc) bool {
	for i := range procs {
		p := procs[i].Proc
		if p.P_stat != darwinSZOMB && p.P_flag&darwinPWEXIT == 0 {
			return false
		}
	}
	return true
}
