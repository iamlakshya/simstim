package filelock

import (
	"context"
	"errors"
	"os"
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

func TestTryLockFileAndUnlockFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "try.lock")
	f1, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f1.Close()
	f2, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()

	if ok, err := TryLockFile(f1, true); err != nil || !ok {
		t.Fatalf("TryLockFile(f1, true) = (%v, %v), want (true, nil)", ok, err)
	}
	if _, err := f1.WriteString("holder-op\n"); err != nil {
		t.Fatalf("write lock holder metadata: %v", err)
	}
	if ok, err := TryLockFile(f2, true); err != nil || ok {
		t.Fatalf("contended TryLockFile(f2, true) = (%v, %v), want (false, nil)", ok, err)
	}
	buf := make([]byte, 32)
	n, rerr := f2.ReadAt(buf, 0)
	if n == 0 || string(buf[:n]) != "holder-op\n" {
		t.Fatalf("contended ReadAt(0) = (%q, %v), want %q", string(buf[:n]), rerr, "holder-op\n")
	}
	if err := UnlockFile(f1); err != nil {
		t.Fatalf("UnlockFile(f1): %v", err)
	}
	if ok, err := TryLockFile(f2, true); err != nil || !ok {
		t.Fatalf("TryLockFile(f2) after unlock = (%v, %v), want (true, nil)", ok, err)
	}
	_ = UnlockFile(f2)
}
