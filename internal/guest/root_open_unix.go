//go:build unix

package guest

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// openRootRegularNoFollow opens rel inside root by walking every path segment
// from root's pinned directory descriptor using openat(..., O_NOFOLLOW|O_CLOEXEC)
// with EINTR retry, opens the leaf with O_NONBLOCK to avoid FIFO hangs, verifies
// on the open descriptor that it is a regular file, and clears O_NONBLOCK before
// returning.
func openRootRegularNoFollow(root *os.Root, rel string) (*os.File, fs.FileInfo, error) {
	parts, err := splitCleanRelParts(rel)
	if err != nil {
		return nil, nil, err
	}
	dirF, err := root.Open(".")
	if err != nil {
		return nil, nil, fmt.Errorf("open root dir: %w", err)
	}
	curFD := int(dirF.Fd())
	closeCur := func() { _ = dirF.Close() }
	for _, seg := range parts[:len(parts)-1] {
		nextFD, openErr := openatUnixNoEINTR(curFD, seg, rel, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC)
		closeCur()
		if openErr != nil {
			return nil, nil, openErr
		}
		curFD = nextFD
		fdToClose := nextFD
		closeCur = func() { _ = unix.Close(fdToClose) }
	}
	leaf := parts[len(parts)-1]
	fd, err := openatUnixNoEINTR(curFD, leaf, rel, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
	closeCur()
	if err != nil {
		return nil, nil, err
	}
	if fd < 0 {
		return nil, nil, fmt.Errorf("invalid fd %d for %s", fd, rel)
	}
	f := os.NewFile(uintptr(fd), rel)
	if f == nil {
		_ = unix.Close(fd)
		return nil, nil, fmt.Errorf("wrap fd for %s", rel)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat %s: %w", rel, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s: %w", rel, errNotRegularFile)
	}
	if err := unix.SetNonblock(int(f.Fd()), false); err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("clear O_NONBLOCK on %s: %w", rel, err)
	}
	return f, fi, nil
}

func openatUnixNoEINTR(dirFD int, name, relPath string, flags int) (int, error) {
	for {
		fd, err := unix.Openat(dirFD, name, flags, 0)
		if err == nil {
			return fd, nil
		}
		if !errors.Is(err, unix.EINTR) {
			return -1, &os.PathError{Op: "open", Path: relPath, Err: err}
		}
	}
}

// chownRootDirNoFollow walks rel inside root using O_DIRECTORY|O_NOFOLLOW
// dirfds and fchowns the target directory descriptor when running as root.
func chownRootDirNoFollow(root *os.Root, rel string, uid, gid int) error {
	parts, err := splitCleanRelParts(rel)
	if err != nil {
		return err
	}
	dirF, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open root dir: %w", err)
	}
	curFD := int(dirF.Fd())
	closeCur := func() { _ = dirF.Close() }
	for _, seg := range parts {
		nextFD, openErr := openatUnixNoEINTR(curFD, seg, rel, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC)
		closeCur()
		if openErr != nil {
			return openErr
		}
		curFD = nextFD
		fdToClose := nextFD
		closeCur = func() { _ = unix.Close(fdToClose) }
	}
	defer closeCur()
	if currentEUID() != 0 {
		return nil
	}
	for {
		err := unix.Fchown(curFD, uid, gid)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("chown dir %s: %w", rel, err)
		}
	}
}
