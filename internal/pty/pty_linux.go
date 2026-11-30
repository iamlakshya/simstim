//go:build linux

package pty

import (
	"fmt"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

func open() (ptmx, tty *os.File, err error) {
	p, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	defer func() {
		if err != nil {
			_ = p.Close()
		}
	}()

	var n uint32
	if err = withFD(p, func(fd int) error {
		var ierr error
		n, ierr = unix.IoctlGetUint32(fd, unix.TIOCGPTN)
		if ierr != nil {
			return fmt.Errorf("ioctl TIOCGPTN: %w", ierr)
		}
		if ierr = unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); ierr != nil {
			return fmt.Errorf("ioctl TIOCSPTLCK: %w", ierr)
		}
		return nil
	}); err != nil {
		return nil, nil, err
	}

	sname := "/dev/pts/" + strconv.FormatUint(uint64(n), 10)
	t, err := os.OpenFile(sname, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", sname, err)
	}
	return p, t, nil
}
