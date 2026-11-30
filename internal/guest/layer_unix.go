//go:build unix

package guest

import (
	"archive/tar"
	"io/fs"
	"os"
	"syscall"
)

type devInoKey struct {
	dev uint64
	ino uint64
}

func isOverlayWhiteout(fi fs.FileInfo) bool {
	if fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Rdev == 0
}

func statHardLink(fi fs.FileInfo) (devInoKey, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink <= 1 {
		return devInoKey{}, false
	}
	return devInoKeyOf(st), true
}

func fillTarOwnership(hdr *tar.Header, fi fs.FileInfo) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		hdr.Uid = int(st.Uid)
		hdr.Gid = int(st.Gid)
	}
}
