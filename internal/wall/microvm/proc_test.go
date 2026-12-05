package microvm

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/wall"
)

func TestTailBufferNegativeAndZeroLimitsDoNotPanic(t *testing.T) {
	for _, limit := range []int{-5, -1, 0} {
		tb := NewTailBuffer(limit)
		if n, err := tb.Write([]byte("abcdef")); err != nil || n != 6 {
			t.Fatalf("NewTailBuffer(%d).Write = (%d, %v), want (6, nil)", limit, n, err)
		}
		if got := tb.String(); got != "" {
			t.Fatalf("NewTailBuffer(%d).String = %q, want empty", limit, got)
		}
	}
	tb := NewTailBuffer(4)
	_, _ = tb.Write([]byte("123456"))
	if got := tb.String(); got != "3456" {
		t.Fatalf("TailBuffer(4) = %q, want 3456", got)
	}
}

func TestVMMProcessKillUsesProcessGuardAndBoundsWaitDelay(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux process group and setsid semantics")
	}
	// Spawn a leader that detaches a long-lived child holding stderr open, then sleeps.
	// SetProcessGroup must configure WaitDelay so Kill does not hang waiting for
	// the detached descendant to close stderr.
	cmd := exec.Command("/bin/sh", "-c", "setsid sleep 20 >/dev/null & echo child-pid=$! >&2; sleep 30")
	stderr := NewTailBuffer(4096)
	cmd.Stderr = stderr
	SetProcessGroup(cmd)
	cmd.WaitDelay = 200 * time.Millisecond
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}

	p := NewVMMProcess()
	p.Attach(cmd, stderr)

	// Give the shell a brief moment to spawn the setsid grandchild before killing.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(stderr.String(), "child-pid=") {
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(func() {
		// Reap/clean up the detached sleep 20 grandchild if still alive.
		for _, line := range strings.Split(stderr.String(), "\n") {
			if pidStr, ok := strings.CutPrefix(strings.TrimSpace(line), "child-pid="); ok {
				var gpid int
				for _, r := range pidStr {
					if r >= '0' && r <= '9' {
						gpid = gpid*10 + int(r-'0')
					}
				}
				if gpid > 1 {
					if proc, ferr := os.FindProcess(gpid); ferr == nil {
						_ = proc.Kill()
					}
				}
			}
		}
	})

	start := time.Now()
	if err := p.Kill(); err != nil {
		t.Fatalf("VMMProcess.Kill: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("VMMProcess.Kill hung for %v on detached stderr descendant", elapsed)
	}

	// Post-exit Kill and Signal must be safe no-ops and never invoke killGroupFn.
	var called atomic.Bool
	p.mu.Lock()
	p.killGroupFn = func(int) error {
		called.Store(true)
		return errors.New("unexpected post-exit kill")
	}
	p.mu.Unlock()
	if err := p.Kill(); err != nil {
		t.Fatalf("second Kill = %v, want nil", err)
	}
	if err := p.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("post-exit Signal = %v, want nil", err)
	}
	if called.Load() {
		t.Fatal("killGroupFn was invoked after process exited")
	}
}

func TestVMMProcessKillReturnsSignallingAndTimeoutErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix process semantics")
	}
	cmd := exec.Command("sleep", "30")
	SetProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	t.Cleanup(func() {
		_ = KillProcessGroup(cmd.Process)
	})

	p := NewVMMProcess()
	wantKillErr := errors.New("permission denied signalling VMM")
	p.killTimeout = 100 * time.Millisecond
	p.killGroupFn = func(int) error { return wantKillErr }
	p.Attach(cmd, NewTailBuffer(1024))

	start := time.Now()
	err := p.Kill()
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("VMMProcess.Kill succeeded despite failed signal and still-running process")
	}
	if !errors.Is(err, wantKillErr) {
		t.Fatalf("Kill error = %v, want wrapped %v", err, wantKillErr)
	}
	if !strings.Contains(err.Error(), "did not exit") || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("Kill error = %q, want bounded wait timeout with Try hint", err.Error())
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Kill took %v, want ~100ms bounded wait", elapsed)
	}

	// Now restore real kill so the child exits cleanly.
	p.mu.Lock()
	p.killGroupFn = nil
	p.killTimeout = 3 * time.Second
	p.mu.Unlock()
	if err := p.Kill(); err != nil {
		t.Fatalf("cleanup Kill: %v", err)
	}
	_ = p.Wait()
}

func TestWaitPollAndStartFailureDetail(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := WaitPoll(ctx, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitPoll(canceled) = %v, want context.Canceled", err)
	}
	if err := WaitPoll(context.Background(), time.Millisecond); err != nil {
		t.Fatalf("WaitPoll(1ms) = %v, want nil", err)
	}
	if got := LastNonEmptyLine("first\n  second  \n\n"); got != "second" {
		t.Fatalf("LastNonEmptyLine = %q, want second", got)
	}
	if got := StartFailureDetail("err line\n", wall.Exit{Code: 2}); got != "exit code 2: err line" {
		t.Fatalf("StartFailureDetail(stderr+code) = %q, want exit code 2: err line", got)
	}
	if got := StartFailureDetail("err line\n", wall.Exit{}); got != "err line" {
		t.Fatalf("StartFailureDetail(stderr only) = %q, want err line", got)
	}
	if got := StartFailureDetail("Error: jail-exec: exec /proc/self/fd/3: permission denied\n\nTry: host-bin --help\n", wall.Exit{Code: 1}); got != "exit code 1: Error: jail-exec: exec /proc/self/fd/3: permission denied" {
		t.Fatalf("StartFailureDetail(trailing Try) = %q, want real error without Try footer", got)
	}
	if got := StartFailureDetail("line1\nline2\nline3\nline4\n", wall.Exit{Signal: "killed"}); got != "signal killed: line2; line3; line4" {
		t.Fatalf("StartFailureDetail(multi-line+signal) = %q, want signal killed: line2; line3; line4", got)
	}
	if got := StartFailureDetail("", wall.Exit{Signal: "killed"}); got != "signal killed" {
		t.Fatalf("StartFailureDetail(signal) = %q, want signal killed", got)
	}
	if got := StartFailureDetail("", wall.Exit{Code: 7}); got != "exit code 7" {
		t.Fatalf("StartFailureDetail(code) = %q, want exit code 7", got)
	}

	p := NewVMMProcess()
	if _, ok := p.ExitStatus(); ok {
		t.Fatal("ExitStatus reported exited before Attach")
	}
	cmd := exec.Command("/bin/sh", "-c", "exit 3")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start exit 3: %v", err)
	}
	p.Attach(cmd, NewTailBuffer(256))
	_ = p.Wait()
	if ex, ok := p.ExitStatus(); !ok || ex.Code != 3 {
		t.Fatalf("ExitStatus = (%+v, %v), want (code 3, true)", ex, ok)
	}
}
