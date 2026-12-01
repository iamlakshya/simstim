//go:build unix

package guest

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func openRootReadOnlyNoFollow(root *os.Root, rel string) (*os.File, error) {
	parts, err := splitKeepRelParts(rel)
	if err != nil {
		return nil, err
	}
	dirFD, err := openUnixNoEINTR(root.Name(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC)
	if err != nil {
		return nil, err
	}
	for _, part := range parts[:len(parts)-1] {
		nextFD, openErr := openatUnixNoEINTR(dirFD, part, rel, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC)
		_ = unix.Close(dirFD)
		if openErr != nil {
			return nil, openErr
		}
		dirFD = nextFD
	}
	leaf := parts[len(parts)-1]
	fd, err := openatUnixNoEINTR(dirFD, leaf, rel, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
	_ = unix.Close(dirFD)
	if err != nil {
		return nil, err
	}
	if fd < 0 {
		return nil, fmt.Errorf("invalid fd %d for %s", fd, rel)
	}
	f := os.NewFile(uintptr(fd), rel)
	if f == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("wrap fd for %s", rel)
	}
	return f, nil
}

func openUnixNoEINTR(path string, flags int) (int, error) {
	for {
		fd, err := unix.Open(path, flags, 0)
		if err == nil {
			return fd, nil
		}
		if !errors.Is(err, unix.EINTR) {
			return -1, &os.PathError{Op: "open", Path: path, Err: err}
		}
	}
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
