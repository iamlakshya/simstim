//go:build unix

package alerts

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/wall/procrun"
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
		return &Error{
			Msg:  fmt.Sprintf("%s can be read by other users (mode %04o), so it is not used", path, st.Mode().Perm()),
			Hint: privateFileRepairHint("chmod 600", path, "Change the file permissions to mode 0600."),
		}
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Getuid() {
		return &Error{
			Msg:  path + " belongs to another user, so it is not used",
			Hint: privateFileRepairHint("chown $USER", path, "Change the file owner to your user."),
		}
	}
	return nil
}

func privateFileRepairHint(prefix, path, fallback string) string {
	if path == "" || hasControlChar(path) {
		return fallback
	}
	q := api.ShellQuote(path)
	if strings.HasPrefix(path, "-") {
		return prefix + " -- " + q
	}
	return prefix + " " + q
}

func hasControlChar(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// ownGroup runs cmd in a process group of its own, and guards timeout/cancel
// group signalling through guard so a reaped PID/PGID is never signalled.
func ownGroup(cmd *exec.Cmd, guard *procrun.ProcessGuard, started <-chan struct{}, cancelMu *sync.Mutex, cancelErr *error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		<-started
		var kerr error
		_, _ = guard.WithLivePID(nil, func(pid int) error {
			kerr = killProcessGroup(pid)
			return kerr
		})
		if kerr != nil {
			cancelMu.Lock()
			*cancelErr = kerr
			cancelMu.Unlock()
		}
		return kerr
	}
	cmd.WaitDelay = 2 * time.Second
}

// killProcessGroup terminates every remaining process in pid's process group.
func killProcessGroup(pid int) error {
	if pid <= 1 || pid == syscall.Getpgrp() {
		return nil
	}
	err := syscall.Kill(-pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stop alert command group %d: %w", pid, err)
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
