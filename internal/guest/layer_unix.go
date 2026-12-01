//go:build unix

package guest

import (
	"archive/tar"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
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

// openLayerRegularFile walks every path component of rel from root with
// O_NOFOLLOW (and O_NONBLOCK on the leaf) so neither a symlink-swap race
// (including in-root symlinks to excluded secrets) nor a FIFO-swap race can
// exfiltrate files or hang serveLayer.
func openLayerRegularFile(root *os.Root, rel string) (*os.File, fs.FileInfo, error) {
	dirF, err := root.Open(".")
	if err != nil {
		return nil, nil, fmt.Errorf("open layer root: %w", err)
	}
	parts := strings.Split(rel, "/")
	curFD := int(dirF.Fd())
	closeCur := func() { _ = dirF.Close() }
	for _, seg := range parts[:len(parts)-1] {
		nextFD, oerr := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		closeCur()
		if oerr != nil {
			return nil, nil, fmt.Errorf("open layer dir %s: %w", seg, oerr)
		}
		curFD = nextFD
		fdToClose := nextFD
		closeCur = func() { _ = unix.Close(fdToClose) }
	}
	base := parts[len(parts)-1]
	fd, err := unix.Openat(curFD, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	closeCur()
	if err != nil {
		return nil, nil, fmt.Errorf("openat layer file %s: %w", rel, err)
	}
	f := os.NewFile(uintptr(fd), rel)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat layer file %s: %w", rel, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, errLayerNotRegular
	}
	if err := unix.SetNonblock(int(f.Fd()), false); err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("clear O_NONBLOCK on %s: %w", rel, err)
	}
	return f, fi, nil
}
