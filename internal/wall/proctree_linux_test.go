//go:build linux

package wall

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestFreezeProcessTreeFailsClosed(t *testing.T) {
	restore := func() {
		procDir = "/proc"
		killProcessFn = syscall.Kill
		descendantPIDsFn = descendantPIDs
		procStateByteFn = procStateByte
		processStopWaitTime = 2 * time.Second
	}
	t.Cleanup(restore)

	t.Run("timeout_waiting_for_stop_thaws_and_fails", func(t *testing.T) {
		restore()
		processStopWaitTime = 30 * time.Millisecond
		var sigs []syscall.Signal
		killProcessFn = func(_ int, sig syscall.Signal) error {
			sigs = append(sigs, sig)
			return nil
		}
		descendantPIDsFn = func(root int) ([]int, error) { return []int{root, root + 1}, nil }
		procStateByteFn = func(pid int) (byte, bool, error) {
			if pid == 1001 {
				return 'R', true, nil // stuck running
			}
			return 'T', true, nil
		}

		_, err := FreezeProcessTree(context.Background(), 1000)
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("FreezeProcessTree = %v, want timeout error", err)
		}
		if !slices.Contains(sigs, syscall.SIGCONT) {
			t.Fatalf("expected SIGCONT thaw on timeout, got signals %v", sigs)
		}
	})

	t.Run("eperm_thaws_and_fails_while_esrch_is_ignored", func(t *testing.T) {
		restore()
		var thawed []int
		killProcessFn = func(pid int, sig syscall.Signal) error {
			if sig == syscall.SIGCONT {
				thawed = append(thawed, pid)
				return nil
			}
			if pid == 2001 {
				return syscall.ESRCH
			}
			if pid == 2002 {
				return syscall.EPERM
			}
			return nil
		}
		descendantPIDsFn = func(int) ([]int, error) { return []int{2000, 2001, 2002}, nil }
		procStateByteFn = func(int) (byte, bool, error) { return 'T', true, nil }

		_, err := FreezeProcessTree(context.Background(), 2000)
		if err == nil || !strings.Contains(err.Error(), "stop sandbox process 2002") {
			t.Fatalf("FreezeProcessTree(EPERM) = %v, want EPERM failure", err)
		}
		if !slices.Contains(thawed, 2000) {
			t.Fatalf("expected PID 2000 to be thawed after EPERM on 2002, thawed=%v", thawed)
		}
	})

	t.Run("unstabilized_spawning_tree_thaws_and_fails", func(t *testing.T) {
		restore()
		pass := 0
		var thawed []int
		killProcessFn = func(pid int, sig syscall.Signal) error {
			if sig == syscall.SIGCONT {
				thawed = append(thawed, pid)
			}
			return nil
		}
		descendantPIDsFn = func(root int) ([]int, error) {
			pass++
			pids := []int{root}
			for i := 1; i <= pass; i++ {
				pids = append(pids, root+i)
			}
			return pids, nil
		}
		procStateByteFn = func(int) (byte, bool, error) { return 'T', true, nil }

		_, err := FreezeProcessTree(context.Background(), 3000)
		if err == nil || !strings.Contains(err.Error(), "did not stabilize") {
			t.Fatalf("FreezeProcessTree(unstable) = %v, want stabilize error", err)
		}
		if !slices.Contains(thawed, 3000) {
			t.Fatalf("expected PID 3000 to be thawed when tree did not stabilize, thawed=%v", thawed)
		}
	})

	t.Run("proc_enumeration_error_fails_closed", func(t *testing.T) {
		restore()
		procDir = filepath.Join(t.TempDir(), "missing-proc")
		var sigs []syscall.Signal
		killProcessFn = func(_ int, sig syscall.Signal) error {
			sigs = append(sigs, sig)
			return nil
		}
		if _, err := FreezeProcessTree(context.Background(), 5000); err == nil {
			t.Fatal("FreezeProcessTree succeeded when /proc could not be enumerated")
		}
		if len(sigs) != 0 {
			t.Fatalf("unexpected signals sent on /proc enumeration failure: %v", sigs)
		}
	})

	t.Run("stat_inspection_error_in_wait_fails_and_thaws", func(t *testing.T) {
		restore()
		var thawed []int
		killProcessFn = func(pid int, sig syscall.Signal) error {
			if sig == syscall.SIGCONT {
				thawed = append(thawed, pid)
			}
			return nil
		}
		descendantPIDsFn = func(int) ([]int, error) { return []int{6000, 6001}, nil }
		procStateByteFn = func(pid int) (byte, bool, error) {
			if pid == 6001 {
				return 0, false, errors.New("read /proc/6001/stat: EIO")
			}
			return 'T', true, nil
		}
		if _, err := FreezeProcessTree(context.Background(), 6000); err == nil || !strings.Contains(err.Error(), "6001") {
			t.Fatalf("FreezeProcessTree(stat error) = %v, want error mentioning 6001", err)
		}
		if !slices.Contains(thawed, 6000) || !slices.Contains(thawed, 6001) {
			t.Fatalf("expected rollback thaw of stopped PIDs, thawed=%v", thawed)
		}
	})

	t.Run("malformed_stat_entry_fails_closed", func(t *testing.T) {
		restore()
		fakeProc := t.TempDir()
		procDir = fakeProc
		if err := os.MkdirAll(filepath.Join(fakeProc, "7000"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fakeProc, "7000", "stat"), []byte("corrupt-no-parens"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := descendantPIDs(7000); err == nil {
			t.Fatal("descendantPIDs accepted malformed /proc/7000/stat")
		}
	})

	t.Run("cancelled_context_skips_sigstop_and_fails_wait", func(t *testing.T) {
		restore()
		var sigs []syscall.Signal
		killProcessFn = func(_ int, sig syscall.Signal) error {
			sigs = append(sigs, sig)
			return nil
		}
		descendantPIDsFn = func(int) ([]int, error) { return []int{8000}, nil }
		procStateByteFn = func(int) (byte, bool, error) { return 'T', true, nil }

		cctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := FreezeProcessTree(cctx, 8000); !errors.Is(err, context.Canceled) {
			t.Fatalf("FreezeProcessTree(cancelled) = %v, want context.Canceled", err)
		}
		if len(sigs) != 0 {
			t.Fatalf("FreezeProcessTree(cancelled) sent signals %v, want none", sigs)
		}
		if err := waitPIDsStopped(cctx, []int{8000}); !errors.Is(err, context.Canceled) {
			t.Fatalf("waitPIDsStopped(cancelled) = %v, want context.Canceled", err)
		}
	})

	t.Run("real_child_process_freezes_and_thaws", func(t *testing.T) {
		restore()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "sleep 30")
		if err := cmd.Start(); err != nil {
			t.Fatalf("start child: %v", err)
		}
		defer func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}()

		stopped, err := FreezeProcessTree(ctx, cmd.Process.Pid)
		if err != nil {
			t.Fatalf("FreezeProcessTree real child: %v", err)
		}
		if !slices.Contains(stopped, cmd.Process.Pid) {
			t.Fatalf("stopped = %v, want pid %d", stopped, cmd.Process.Pid)
		}
		if err := ThawProcessTree(cmd.Process.Pid, stopped); err != nil {
			t.Fatalf("ThawProcessTree: %v", err)
		}
	})
}

func TestThawProcessTreeReturnsNonESRCHErrors(t *testing.T) {
	restore := func() {
		procDir = "/proc"
		killProcessFn = syscall.Kill
		descendantPIDsFn = descendantPIDs
	}
	t.Cleanup(restore)

	var signalled []int
	killProcessFn = func(pid int, sig syscall.Signal) error {
		if sig != syscall.SIGCONT {
			return nil
		}
		signalled = append(signalled, pid)
		switch pid {
		case 4001:
			return syscall.ESRCH
		case 4002:
			return syscall.EPERM
		default:
			return nil
		}
	}
	descendantPIDsFn = func(int) ([]int, error) { return []int{4000, 4001, 4002, 4003}, nil }

	err := ThawProcessTree(4000, []int{4000, 4001, 4002})
	if err == nil || !errors.Is(err, syscall.EPERM) || !strings.Contains(err.Error(), "4002") {
		t.Fatalf("ThawProcessTree = %v, want EPERM mentioning PID 4002", err)
	}
	for _, wantPID := range []int{4000, 4001, 4002, 4003} {
		if !slices.Contains(signalled, wantPID) {
			t.Errorf("PID %d was not sent SIGCONT; signalled=%v", wantPID, signalled)
		}
	}
}
