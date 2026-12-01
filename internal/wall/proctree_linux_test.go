//go:build linux

package wall

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestFreezeProcessTreeFailsClosed(t *testing.T) {
	restore := func() {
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
		descendantPIDsFn = func(root int) []int { return []int{root, root + 1} }
		procStateByteFn = func(pid int) (byte, bool) {
			if pid == 1001 {
				return 'R', true // stuck running
			}
			return 'T', true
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
		descendantPIDsFn = func(int) []int { return []int{2000, 2001, 2002} }
		procStateByteFn = func(int) (byte, bool) { return 'T', true }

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
		descendantPIDsFn = func(root int) []int {
			pass++
			pids := []int{root}
			for i := 1; i <= pass; i++ {
				pids = append(pids, root+i)
			}
			return pids
		}
		procStateByteFn = func(int) (byte, bool) { return 'T', true }

		_, err := FreezeProcessTree(context.Background(), 3000)
		if err == nil || !strings.Contains(err.Error(), "did not stabilize") {
			t.Fatalf("FreezeProcessTree(unstable) = %v, want stabilize error", err)
		}
		if !slices.Contains(thawed, 3000) {
			t.Fatalf("expected PID 3000 to be thawed when tree did not stabilize, thawed=%v", thawed)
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
	descendantPIDsFn = func(int) []int { return []int{4000, 4001, 4002, 4003} }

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
