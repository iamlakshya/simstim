//go:build linux

package host

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func matchesHolderProc(pid int, id, holderBinary string) bool {
	if pid <= 1 || id == "" {
		return false
	}
	if !sameHelperExecutable(pid) && !matchesHolderBinary(pid, holderBinary) {
		return false
	}
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return false
	}
	b = bytes.TrimRight(b, "\x00")
	if len(b) == 0 {
		return false
	}
	parts := bytes.Split(b, []byte{0})
	args := make([]string, len(parts))
	for i, part := range parts {
		args[i] = string(part)
	}
	return isHolderSubcmdArgv(args, id)
}

func matchesHolderBinary(pid int, holderBinary string) bool {
	if holderBinary == "" || pid <= 1 {
		return false
	}
	target, err := os.Readlink(filepath.Join(procRoot, strconv.Itoa(pid), "exe"))
	if err != nil {
		return false
	}
	return strings.TrimSuffix(target, " (deleted)") == holderBinary
}

func procStartTime(pid int) (string, bool) {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return "", false
	}
	closeIdx := bytes.LastIndexByte(b, ')')
	if closeIdx < 0 || closeIdx+2 >= len(b) {
		return "", false
	}
	fields := strings.Fields(string(b[closeIdx+2:]))
	// Field 22 of /proc/<pid>/stat is starttime; fields[0] is field 3 (state),
	// so starttime is at index 19.
	if len(fields) <= 19 {
		return "", false
	}
	return fields[19], true
}

func waitGoneHolder(pid int, id, holderBinary string, timeout time.Duration) bool {
	if procRoot == "/proc" {
		if pfd, err := unix.PidfdOpen(pid, 0); err == nil {
			defer func() { _ = unix.Close(pfd) }()
			if !matchesHolderProc(pid, id, holderBinary) {
				return true
			}
			return waitGonePidfd(pfd, pid, timeout)
		} else if errors.Is(err, unix.ESRCH) {
			return true
		}
	}
	startTok, ok := procStartTime(pid)
	if !ok || !matchesHolderProc(pid, id, holderBinary) {
		return true
	}
	return waitGoneStartTime(pid, startTok, timeout)
}

func killHolderSafe(pid int, id, holderBinary string, checkIdentity bool) (killed, mismatched bool) {
	if procRoot == "/proc" {
		pfd, err := unix.PidfdOpen(pid, 0)
		if err == nil {
			defer func() { _ = unix.Close(pfd) }()
			if checkIdentity && !matchesHolderProc(pid, id, holderBinary) {
				return false, true
			}
			if serr := unix.PidfdSendSignal(pfd, unix.SIGTERM, nil, 0); errors.Is(serr, unix.ESRCH) {
				return true, false
			}
			if waitGonePidfd(pfd, pid, stopWait) {
				return true, false
			}
			if serr := unix.PidfdSendSignal(pfd, unix.SIGKILL, nil, 0); errors.Is(serr, unix.ESRCH) {
				return true, false
			}
			return waitGonePidfd(pfd, pid, stopWait), false
		}
		if errors.Is(err, unix.ESRCH) {
			return true, false
		}
	}
	startTok, ok := procStartTime(pid)
	if !ok {
		return true, false
	}
	if checkIdentity && !matchesHolderProc(pid, id, holderBinary) {
		return false, true
	}
	if cur, ok := procStartTime(pid); !ok || cur != startTok {
		return true, false
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
	if waitGoneStartTime(pid, startTok, stopWait) {
		return true, false
	}
	if cur, ok := procStartTime(pid); !ok || cur != startTok {
		return true, false
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	return waitGoneStartTime(pid, startTok, stopWait), false
}

func waitGonePidfd(pfd, pid int, timeout time.Duration) bool {
	if pfd < 0 || pfd > math.MaxInt32 {
		return waitGone(pid, timeout)
	}
	deadline := time.Now().Add(timeout)
	for {
		var ws syscall.WaitStatus
		if p, _ := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil); p == pid {
			return true
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return false
		}
		pollMS := min(int(rem.Milliseconds()), 25)
		if pollMS < 1 {
			pollMS = 1
		}
		fds := []unix.PollFd{{Fd: int32(pfd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, pollMS)
		if err == nil && n > 0 && fds[0].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLNVAL) != 0 {
			_, _ = syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
			return true
		}
	}
}

func waitGoneStartTime(pid int, startTok string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	wait := 10 * time.Millisecond
	for {
		var ws syscall.WaitStatus
		if p, _ := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil); p == pid {
			return true
		}
		cur, ok := procStartTime(pid)
		if !ok || cur != startTok {
			return true
		}
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return true
		}
		if processIsZombie(pid) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(wait)
		if wait < 50*time.Millisecond {
			wait *= 2
		}
	}
}

// waitGone waits until the process pid has exited, for timeout at most. It
// reaps the process when it is a child of this one, since a child that is
// not reaped still answers kill(pid, 0). When pid is a zombie owned by another
// parent, it also counts as exited because the process has already terminated.
func waitGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	wait := 10 * time.Millisecond
	for {
		var ws syscall.WaitStatus
		if p, _ := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil); p == pid {
			return true
		}
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) || processIsZombie(pid) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(wait)
		if wait < 50*time.Millisecond {
			wait *= 2
		}
	}
}
