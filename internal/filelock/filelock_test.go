package filelock

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestLockSharedExclusiveAndCancel(t *testing.T) {
	p := filepath.Join(t.TempDir(), "test.lock")

	unlock, err := Lock(p, time.Second, true)
	if err != nil {
		t.Fatalf("exclusive Lock: %v", err)
	}
	if _, err := Lock(p, 30*time.Millisecond, true); !errors.Is(err, ErrBusy) {
		t.Fatalf("contended exclusive Lock = %v, want ErrBusy", err)
	}
	if _, err := Lock(p, 30*time.Millisecond, false); !errors.Is(err, ErrBusy) {
		t.Fatalf("contended shared Lock = %v, want ErrBusy", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := LockContext(ctx, p, time.Second, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled LockContext = %v, want context.Canceled", err)
	}
	unlock()

	s1, err := Lock(p, time.Second, false)
	if err != nil {
		t.Fatalf("first shared Lock: %v", err)
	}
	s2, err := Lock(p, time.Second, false)
	if err != nil {
		t.Fatalf("second shared Lock: %v", err)
	}
	if _, err := Lock(p, 30*time.Millisecond, true); !errors.Is(err, ErrBusy) {
		t.Fatalf("exclusive while shared held = %v, want ErrBusy", err)
	}
	s1()
	s2()

	unlock2, err := Lock(p, time.Second, true)
	if err != nil {
		t.Fatalf("re-acquire exclusive Lock: %v", err)
	}
	unlock2()
}

func TestLockUntilWaitsAndCancels(t *testing.T) {
	p := filepath.Join(t.TempDir(), "until.lock")
	unlock, err := LockUntil(context.Background(), p, true)
	if err != nil {
		t.Fatalf("LockUntil initial: %v", err)
	}
	tctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := LockUntil(tctx, p, true); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("contended LockUntil = %v, want context.DeadlineExceeded", err)
	}
	done := make(chan error, 1)
	go func() {
		u2, err := LockUntil(context.Background(), p, true)
		if err == nil {
			u2()
		}
		done <- err
	}()
	time.Sleep(15 * time.Millisecond)
	unlock()
	if err := <-done; err != nil {
		t.Fatalf("LockUntil after release: %v", err)
	}
}
