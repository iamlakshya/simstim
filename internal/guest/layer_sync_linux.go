//go:build linux

package guest

import (
	"os"

	"golang.org/x/sys/unix"
)

func syncGuestFS() {
	unix.Sync()
}

func dropFileCache(f *os.File) {
	if f == nil {
		return
	}
	_ = unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED)
}
