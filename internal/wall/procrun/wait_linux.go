//go:build linux

package procrun

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// waitUnreaped blocks until pid becomes waitable without reaping it so the
// kernel keeps the PID reserved until cmd.Wait() runs after ProcessGuard
// invalidates the PID. It reports whether pid's exit was actually observed
// (or pid is already gone with ECHILD); on any other waitid error it returns
// false so ProcessGuard keeps the PID live while cmd.Wait runs.
func waitUnreaped(pid int) bool {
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
		return errno == 0 || errno == unix.ECHILD
	}
}
