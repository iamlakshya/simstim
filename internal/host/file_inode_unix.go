//go:build unix

package host

import (
	"os"
	"syscall"
)

// fileInode is fi's inode number, so a log reader can tell a rotated file
// from the one it was reading. It is 0 when the system gives none.
func fileInode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		return uint64(st.Ino) //nolint:unconvert // Ino is uint32 on some systems
	}
	return 0
}
