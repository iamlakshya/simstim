package microvm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckSocketRunningReturnsProbeTimeoutAndStopsWaitSocketGone(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "vmm.sock")
	if err := os.WriteFile(sock, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	probe := func(tctx context.Context) error {
		<-tctx.Done()
		return tctx.Err()
	}

	start := time.Now()
	running, err := CheckSocketRunning(context.Background(), sock, probe, nil)
	if !running {
		t.Fatalf("CheckSocketRunning on stalled probe returned running=false, want true")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("CheckSocketRunning on stalled probe err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("CheckSocketRunning probe timeout elapsed = %v, want ~1s", elapsed)
	}

	// WaitSocketGone must surface the probe timeout instead of polling forever.
	calls := 0
	exit := WaitSocketGone(func(ctx context.Context) (bool, error) {
		calls++
		return CheckSocketRunning(ctx, sock, probe, nil)
	})
	if exit.Code != 1 || !errors.Is(exit.Err, context.DeadlineExceeded) {
		t.Fatalf("WaitSocketGone on stalled probe = %+v, want Code=1 with DeadlineExceeded", exit)
	}
	if calls != 1 {
		t.Fatalf("WaitSocketGone polled %d times after probe timeout, want 1", calls)
	}

	// Missing socket returns (false, nil).
	running, err = CheckSocketRunning(context.Background(), filepath.Join(t.TempDir(), "absent.sock"), probe, nil)
	if running || err != nil {
		t.Fatalf("CheckSocketRunning(absent) = (%v, %v), want (false, nil)", running, err)
	}
}

func TestRunPausedSnapshotRecoversAmbiguousPauseFailure(t *testing.T) {
	t.Run("resumes VM on detached context when pause failed after pausing", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		resumed := false
		var resumeCtxErr error
		err := RunPausedSnapshot(
			ctx,
			func(context.Context) error {
				cancel()
				return context.Canceled
			},
			func(context.Context) error {
				t.Fatal("snap must not run after pause failure")
				return nil
			},
			func(rctx context.Context) error {
				resumed = true
				resumeCtxErr = rctx.Err()
				return nil
			},
			func(ictx context.Context) (bool, error) {
				if ictx.Err() != nil {
					t.Errorf("isPaused received cancelled ctx: %v", ictx.Err())
				}
				return true, nil
			},
		)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunPausedSnapshot err = %v, want context.Canceled", err)
		}
		if !resumed || resumeCtxErr != nil {
			t.Fatalf("resumed=%v resumeCtxErr=%v, want true and nil", resumed, resumeCtxErr)
		}
	})

	t.Run("skips resume when VM stayed running", func(t *testing.T) {
		pauseErr := errors.New("pause refused")
		resumed := false
		err := RunPausedSnapshot(
			context.Background(),
			func(context.Context) error { return pauseErr },
			func(context.Context) error { return nil },
			func(context.Context) error {
				resumed = true
				return nil
			},
			func(context.Context) (bool, error) { return false, nil },
		)
		if !errors.Is(err, pauseErr) {
			t.Fatalf("err = %v, want %v", err, pauseErr)
		}
		if resumed {
			t.Fatal("resume must not be called when VM is confirmed running")
		}
	})

	t.Run("joins pause and recovery resume errors", func(t *testing.T) {
		pauseErr := errors.New("pause timed out")
		resumeErr := errors.New("vmm wedged")
		err := RunPausedSnapshot(
			context.Background(),
			func(context.Context) error { return pauseErr },
			func(context.Context) error { return nil },
			func(context.Context) error { return resumeErr },
			func(context.Context) (bool, error) { return true, nil },
		)
		if !errors.Is(err, pauseErr) || !errors.Is(err, resumeErr) || !strings.Contains(err.Error(), "resume VM after pause failure") {
			t.Fatalf("err = %v, want joined pause and resume errors", err)
		}
	})

	t.Run("joins pause and inspect errors", func(t *testing.T) {
		pauseErr := errors.New("pause lost response")
		inspectErr := errors.New("socket broken")
		err := RunPausedSnapshot(
			context.Background(),
			func(context.Context) error { return pauseErr },
			func(context.Context) error { return nil },
			func(context.Context) error {
				t.Fatal("resume must not run when state inspection failed")
				return nil
			},
			func(context.Context) (bool, error) { return false, inspectErr },
		)
		if !errors.Is(err, pauseErr) || !errors.Is(err, inspectErr) {
			t.Fatalf("err = %v, want joined pause and inspect errors", err)
		}
	})
}
