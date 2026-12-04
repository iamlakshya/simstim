package hosttest

import (
	"os"
	"syscall"
	"testing"
	"time"
)

func TestWaitProcessExitHandlesEPERMAndZombie(t *testing.T) {
	origKill := waitKillZero
	origZombie := waitIsZombie
	t.Cleanup(func() {
		waitKillZero = origKill
		waitIsZombie = origZombie
	})

	// os.Getppid() is never a child of this process, so Wait4 returns ECHILD.
	pid := os.Getppid()

	// EPERM must not be treated as exited.
	waitKillZero = func(int) error { return syscall.EPERM }
	waitIsZombie = func(int) bool { return false }
	if waitProcessExit(pid, time.Now().Add(25*time.Millisecond)) {
		t.Fatal("waitProcessExit treated EPERM as exited")
	}

	// A zombie owned by another parent counts as exited immediately.
	waitKillZero = func(int) error { return nil }
	waitIsZombie = func(int) bool { return true }
	start := time.Now()
	if !waitProcessExit(pid, start.Add(5*time.Second)) {
		t.Fatal("waitProcessExit did not treat zombie process as exited")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("waitProcessExit spun %s on zombie process", elapsed)
	}

	// ESRCH counts as exited immediately.
	waitKillZero = func(int) error { return syscall.ESRCH }
	waitIsZombie = func(int) bool { return false }
	if !waitProcessExit(pid, time.Now().Add(time.Second)) {
		t.Fatal("waitProcessExit did not treat ESRCH as exited")
	}
}
