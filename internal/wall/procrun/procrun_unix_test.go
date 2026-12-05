//go:build unix

package procrun

import (
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestProcessGuardReapKeepsPIDLiveWhenExitWatchFails(t *testing.T) {
	orig := waitUnreapedFn
	watchCalled := make(chan struct{}, 1)
	waitUnreapedFn = func(int) bool {
		select {
		case watchCalled <- struct{}{}:
		default:
		}
		return false
	}
	t.Cleanup(func() { waitUnreapedFn = orig })

	cmd := exec.Command("/bin/sh", "-c", "sleep 30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })

	var g ProcessGuard
	g.SetPID(pid)

	reapDone := make(chan error, 1)
	go func() { reapDone <- g.Reap(cmd) }()

	<-watchCalled
	// Allow Reap to enter cmd.Wait(); PID must remain live because watch failed.
	time.Sleep(40 * time.Millisecond)
	if got := g.PID(); got != pid {
		t.Fatalf("PID() while cmd still running after failed exit watch = %d, want %d", got, pid)
	}
	ran, err := g.WithLivePID(nil, func(livePID int) error {
		return syscall.Kill(-livePID, syscall.SIGKILL)
	})
	if !ran || err != nil {
		t.Fatalf("WithLivePID kill after failed watch = (ran=%v, err=%v), want (true, nil)", ran, err)
	}

	select {
	case <-reapDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Reap did not return after child was killed")
	}
	if got := g.PID(); got != 0 {
		t.Fatalf("PID() after Reap returned = %d, want 0", got)
	}
}

func TestProcessGuardReapUnblocksWhenDescendantHoldsStderr(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "sleep 30 & exit 0")
	cmd.Stderr = NewBoundedBuffer(4096)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })

	var g ProcessGuard
	g.SetPID(pid)

	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- g.Reap(cmd) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Reap: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Reap hung past %v with descendant holding stderr", time.Since(start))
	}
	if got := g.PID(); got != 0 {
		t.Fatalf("PID() after Reap = %d, want 0", got)
	}
}
