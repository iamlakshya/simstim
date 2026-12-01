//go:build unix

package alerts

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// openNonBlock opens path read-only without blocking on FIFOs or special files.
func openNonBlock(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// checkPrivateInfo fails when an opened file is not a regular file, can be read
// by anyone but its owner, or belongs to someone else.
func checkPrivateInfo(path string, st fs.FileInfo) error {
	if !st.Mode().IsRegular() {
		return &Error{Msg: path + " is not a regular file, so it is not used", Hint: "Use a regular file with mode 600."}
	}
	if st.Mode().Perm()&0o077 != 0 {
		return &Error{Msg: fmt.Sprintf("%s can be read by other users (mode %04o), so it is not used", path, st.Mode().Perm()),
			Hint: "chmod 600 " + path}
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Getuid() {
		return &Error{Msg: path + " belongs to another user, so it is not used", Hint: "chown $USER " + path}
	}
	return nil
}

// ownGroup runs cmd in a process group of its own, and makes a timeout stop
// the whole group, so a command's children cannot outlive it.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return killGroup(cmd)
	}
	cmd.WaitDelay = 2 * time.Second
}

// killGroup terminates every remaining process in cmd's own process group.
func killGroup(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return nil
	}
	err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stop alert command group %d: %w", cmd.Process.Pid, err)
	}
	return nil
}

// shell is the program that runs a command destination.
const shell = "/bin/sh"

// withLock runs fn with path open and locked against every other holder on
// the host. It gives up when ctx ends rather than hold up a delivery.
func withLock(ctx context.Context, path string, fn func(f *os.File) error) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("lock %s: %w", path, err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("lock %s: %w", path, ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	defer func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) }()
	return fn(f)
}
