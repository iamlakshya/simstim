//go:build linux

package wall

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ProbeReflink reports whether the filesystem holding dir supports FICLONE
// copy-on-write reflinks. If dir does not exist yet, it checks its parent.
func ProbeReflink(dir string) bool {
	if dir == "" {
		return false
	}
	target := dir
	for {
		if fi, err := os.Stat(target); err == nil && fi.IsDir() {
			break
		}
		parent := filepath.Dir(target)
		if parent == target {
			return false
		}
		target = parent
	}
	src, err := os.CreateTemp(target, ".reflink-src-*")
	if err != nil {
		return false
	}
	srcName := src.Name()
	defer os.Remove(srcName)
	defer src.Close()

	var block [4096]byte
	block[0] = 'r'
	if _, err := src.Write(block[:]); err != nil {
		return false
	}
	dst, err := os.CreateTemp(target, ".reflink-dst-*")
	if err != nil {
		return false
	}
	dstName := dst.Name()
	defer os.Remove(dstName)
	defer dst.Close()

	return unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())) == nil
}
