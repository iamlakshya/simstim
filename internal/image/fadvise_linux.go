//go:build linux

package image

import (
	"os"

	"golang.org/x/sys/unix"
)

func dropFileCache(f *os.File) {
	if f == nil {
		return
	}
	_ = unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED)
}
