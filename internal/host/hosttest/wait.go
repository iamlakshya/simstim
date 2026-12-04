package hosttest

import (
	"errors"
	"fmt"
	"syscall"
	"testing"
	"time"
)

// Reap waits until the process pid has exited, and reaps it when it is a
// child of this process. After the timeout it kills the process and runs a
// bounded post-kill reap without leaving a background goroutine behind.
func Reap(pid int, timeout time.Duration) error {
	if pid <= 0 {
		return nil
	}
	if waitProcessExit(pid, time.Now().Add(timeout)) {
		return nil
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	_ = waitProcessExit(pid, time.Now().Add(time.Second))
	return fmt.Errorf("process %d did not exit within %s", pid, timeout)
}

var (
	waitKillZero = func(pid int) error { return syscall.Kill(pid, 0) }
	waitIsZombie = isProcessZombie
)

func waitProcessExit(pid int, deadline time.Time) bool {
	for {
		var ws syscall.WaitStatus
		wpid, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		switch {
		case err == nil && wpid == pid:
			return true
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.ECHILD):
			if errors.Is(waitKillZero(pid), syscall.ESRCH) || waitIsZombie(pid) {
				return true
			}
		case err != nil:
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// DefaultWaitTimeout is a generous polling deadline used by Eventually and
// Terminal.WaitFor so asynchronous operations do not flake under heavy CPU load.
const DefaultWaitTimeout = 30 * time.Second

// Eventually polls cond until it is true, or fails the test after DefaultWaitTimeout.
func Eventually(t testing.TB, what string, cond func() bool) {
	t.Helper()
	WaitFor(t, DefaultWaitTimeout, what, cond)
}

// WaitFor polls cond until it is true, or fails the test after timeout.
func WaitFor(t testing.TB, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", timeout, what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
