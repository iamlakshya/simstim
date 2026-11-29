//go:build linux

package guest

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

const (
	// Standard Linux <linux/fs.h> filesystem freeze/thaw ioctl numbers:
	//   FIFREEZE = _IOWR('X', 119, int)
	//   FITHAW   = _IOWR('X', 120, int)
	ioctlFIFREEZE = 0xc0045877
	ioctlFITHAW   = 0xc0045878
)

func freezeMountFS(path string) (any, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open mount %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	// Flush dirty pages before freezing so the disk image is clean.
	_ = unix.Syncfs(int(f.Fd()))
	if err := unix.IoctlSetInt(int(f.Fd()), ioctlFIFREEZE, 0); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("FIFREEZE %s: %w", path, err)
	}
	return f, nil
}

func thawMountFS(handle any) error {
	f, ok := handle.(*os.File)
	if !ok || f == nil {
		return nil
	}
	defer f.Close()
	if err := unix.IoctlSetInt(int(f.Fd()), ioctlFITHAW, 0); err != nil && !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("FITHAW: %w", err)
	}
	return nil
}
