//go:build darwin

package pty

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const iocParmMask = 0x1fff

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

	sname, err := ptsname(p)
	if err != nil {
		return nil, nil, err
	}
	if err = withFD(p, func(fd int) error {
		if ierr := unix.IoctlSetInt(fd, unix.TIOCPTYGRANT, 0); ierr != nil {
			return fmt.Errorf("ioctl TIOCPTYGRANT: %w", ierr)
		}
		if ierr := unix.IoctlSetInt(fd, unix.TIOCPTYUNLK, 0); ierr != nil {
			return fmt.Errorf("ioctl TIOCPTYUNLK: %w", ierr)
		}
		return nil
	}); err != nil {
		return nil, nil, err
	}

	t, err := os.OpenFile(sname, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", sname, err)
	}
	return p, t, nil
}

func ptsname(f *os.File) (string, error) {
	const bufLen = (unix.TIOCPTYGNAME >> 16) & iocParmMask
	buf := make([]byte, bufLen)
	err := withFD(f, func(fd int) error {
		// Convert &buf[0] directly in the syscall.Syscall argument list so Go's
		// unsafe.Pointer Rule 4 keeps buf pinned across the syscall.
		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			uintptr(fd),
			uintptr(unix.TIOCPTYGNAME),
			uintptr(unsafe.Pointer(&buf[0])), //nolint:gosec // G103: TIOCPTYGNAME writes NUL-terminated slave path; Rule-4-safe inline conversion
		)
		if errno != 0 {
			return fmt.Errorf("ioctl TIOCPTYGNAME: %w", errno)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	idx := bytes.IndexByte(buf, 0)
	if idx < 0 {
		return "", errors.New("TIOCPTYGNAME string not NUL-terminated")
	}
	return string(buf[:idx]), nil
}
