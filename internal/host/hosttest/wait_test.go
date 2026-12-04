package hosttest

import (
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func TestReapTimeoutKillsAndReapsWithoutLeakingGoroutines(t *testing.T) {
	runtime.GC()
	before := runtime.NumGoroutine()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	pid := cmd.Process.Pid
	err := Reap(pid, 20*time.Millisecond)
	if err == nil {
		t.Fatal("expected timeout error from Reap")
	}
	if kerr := syscall.Kill(pid, 0); kerr == nil {
		t.Fatalf("process %d still alive after Reap timeout", pid)
	}
	runtime.GC()
	time.Sleep(10 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+2 {
		t.Fatalf("Reap leaked goroutines on timeout: before=%d after=%d", before, after)
	}
}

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
