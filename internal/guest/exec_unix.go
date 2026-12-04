//go:build unix

package guest

import (
	"errors"
	"math"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func setExecSysProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func pgidAlive(pgid int) bool {
	return pgid > 1 && syscall.Kill(-pgid, 0) == nil
}

func killExecGroup(pid int, reaped <-chan struct{}) {
	if pid <= 0 {
		return
	}
	select {
	case <-reaped:
		return
	default:
	}
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	t := time.NewTimer(2 * time.Second)
	defer t.Stop()
	select {
	case <-reaped:
	case <-t.C:
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}

func classifyExecStartErr(err error) int {
	if errors.Is(err, syscall.ENOENT) {
		return 127
	}
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOEXEC) || errors.Is(err, syscall.EISDIR) || errors.Is(err, syscall.ENOTDIR) {
		return 126
	}
	return 125
}

func exitCodeFromWaitErr(err error) int {
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return 125
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	if code := ee.ExitCode(); code >= 0 {
		return code
	}
	return 125
}

// pipeWritersClosed reports whether all write ends of pipe have closed
// (POLLHUP), meaning any remaining unread bytes in the kernel pipe buffer
// belong to already-exited writers and will end cleanly at io.EOF.
func pipeWritersClosed(pipe *os.File) bool {
	if pipe == nil {
		return true
	}
	rc, err := pipe.SyscallConn()
	if err != nil {
		return false
	}
	closed := false
	_ = rc.Control(func(fd uintptr) {
		if fd > math.MaxInt32 {
			return
		}
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		for {
			n, perr := unix.Poll(pfd, 0)
			if errors.Is(perr, unix.EINTR) {
				continue
			}
			if perr == nil && n > 0 && pfd[0].Revents&unix.POLLHUP != 0 {
				closed = true
			}
			return
		}
	})
	return closed
}
