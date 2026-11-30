package hosttest

import (
	"errors"
	"fmt"
	"syscall"
	"testing"
	"time"
)

// Reap waits until the process pid has exited, and reaps it when it is a
// child of this process. After the timeout it kills the process.
func Reap(pid int, timeout time.Duration) error {
	if pid <= 0 {
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var ws syscall.WaitStatus
		if _, err := syscall.Wait4(pid, &ws, 0, nil); err == nil || !errors.Is(err, syscall.ECHILD) {
			return
		}
		// Not a child of this process: wait until it is gone.
		for syscall.Kill(pid, 0) == nil {
			time.Sleep(5 * time.Millisecond)
		}
	}()
	select {
	case <-done:
		return nil
	case <-time.After(timeout):
		_ = syscall.Kill(pid, syscall.SIGKILL)
		return fmt.Errorf("process %d did not exit within %s", pid, timeout)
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
