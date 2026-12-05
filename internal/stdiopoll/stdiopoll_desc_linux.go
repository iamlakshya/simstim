//go:build linux

package stdiopoll

import (
	"os"

	"golang.org/x/sys/unix"
)

// kcmpFile is Linux's KCMP_FILE constant from <linux/kcmp.h>, comparing
// whether two descriptors refer to the same kernel open file description.
const kcmpFile = 0

func kcmpSameFile(fd1, fd2 uintptr) (same, known bool) {
	pid := os.Getpid()
	if pid <= 0 {
		return false, false
	}
	r1, _, errno := unix.Syscall6(
		unix.SYS_KCMP,
		uintptr(pid),
		uintptr(pid),
		kcmpFile,
		fd1,
		fd2,
		0,
	)
	if errno != 0 {
		return false, false
	}
	return r1 == 0, true
}
