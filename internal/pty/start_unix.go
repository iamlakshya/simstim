//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package pty

import (
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// StartWithSize allocates a pseudo-terminal, sets its initial window size when
// ws is non-nil, attaches cmd's unset standard streams to the slave, starts cmd
// in a new session with the slave as its controlling terminal, and returns the
// master file.
func StartWithSize(cmd *exec.Cmd, ws *Winsize) (*os.File, error) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
	cmd.SysProcAttr.Setctty = true

	ptmx, tty, err := Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tty.Close() }()

	if ws != nil {
		if err := Setsize(ptmx, ws); err != nil {
			_ = ptmx.Close()
			return nil, err
		}
	}
	ctty := -1
	if cmd.Stdin == nil {
		cmd.Stdin = tty
		ctty = 0
	}
	if cmd.Stdout == nil {
		cmd.Stdout = tty
		if ctty < 0 {
			ctty = 1
		}
	}
	if cmd.Stderr == nil {
		cmd.Stderr = tty
		if ctty < 0 {
			ctty = 2
		}
	}
	if ctty < 0 {
		cmd.ExtraFiles = append(cmd.ExtraFiles, tty)
		ctty = 3 + len(cmd.ExtraFiles) - 1
	}
	cmd.SysProcAttr.Ctty = ctty
	if err := cmd.Start(); err != nil {
		_ = ptmx.Close()
		return nil, fmt.Errorf("start command on pty: %w", err)
	}
	return ptmx, nil
}

// Setsize sets the window size of terminal file t.
func Setsize(t *os.File, ws *Winsize) error {
	if ws == nil {
		return nil
	}
	uws := &unix.Winsize{
		Row:    ws.Rows,
		Col:    ws.Cols,
		Xpixel: ws.X,
		Ypixel: ws.Y,
	}
	return withFD(t, func(fd int) error {
		if err := unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, uws); err != nil {
			return fmt.Errorf("ioctl TIOCSWINSZ: %w", err)
		}
		return nil
	})
}

// GetsizeFull reads the full window size (cells and pixels) of terminal file t.
func GetsizeFull(t *os.File) (*Winsize, error) {
	var uws *unix.Winsize
	err := withFD(t, func(fd int) error {
		var ierr error
		uws, ierr = unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ)
		if ierr != nil {
			return fmt.Errorf("ioctl TIOCGWINSZ: %w", ierr)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &Winsize{
		Rows: uws.Row,
		Cols: uws.Col,
		X:    uws.Xpixel,
		Y:    uws.Ypixel,
	}, nil
}

// withFD runs fn on f's underlying file descriptor while keeping f alive and
// preserving its pollable non-blocking mode whenever SyscallConn is available.
func withFD(f *os.File, fn func(fd int) error) error {
	if sc, err := f.SyscallConn(); err == nil {
		var fnErr error
		if cerr := sc.Control(func(fd uintptr) {
			if fd > math.MaxInt {
				fnErr = fmt.Errorf("invalid pty file descriptor: %w", syscall.EBADF)
				return
			}
			fnErr = fn(int(fd))
		}); cerr != nil {
			return fmt.Errorf("control pty fd: %w", cerr)
		}
		return fnErr
	}
	raw := f.Fd()
	if raw > math.MaxInt {
		return fmt.Errorf("invalid pty file descriptor: %w", syscall.EBADF)
	}
	err := fn(int(raw))
	runtime.KeepAlive(f)
	return err
}
