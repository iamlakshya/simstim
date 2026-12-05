package atomicfile

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestWriteFileOverwritePermissionsAndCleanup(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "config.toml")

	if err := WriteFile(dst, []byte("first\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(first): %v", err)
	}
	if err := WriteFile(dst, []byte("second\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(second): %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "second\n" {
		t.Fatalf("ReadFile = (%q, %v), want second", got, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(dst)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %o, want 0600", info.Mode().Perm())
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "config.toml" {
		t.Fatalf("unexpected directory entries after write: %v, %v", entries, err)
	}
}

func TestWriteFileCancelBeforeStageAndBeforeCommit(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "state.json")
	if err := os.WriteFile(dst, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Cancel before staging.
	if err := WriteFileCancel(dst, []byte("new\n"), 0o600, func() error {
		return context.Canceled
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("WriteFileCancel pre-stage = %v, want context.Canceled", err)
	}

	// Cancel right before rename (second checkCancel call inside WriteRootCancel).
	calls := 0
	err := WriteFileCancel(dst, []byte("new\n"), 0o600, func() error {
		calls++
		if calls >= 3 {
			return context.DeadlineExceeded
		}
		return nil
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WriteFileCancel pre-commit = %v, want context.DeadlineExceeded", err)
	}
	got, rerr := os.ReadFile(dst)
	if rerr != nil || string(got) != "keep\n" {
		t.Fatalf("dst after cancelled write = (%q, %v), want keep", got, rerr)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file after cancelled write: %s", e.Name())
		}
	}
}

func TestWriteDirConfinesToRoot(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "escape")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := WriteDir(dir, filepath.Join("escape", "pwn.txt"), []byte("bad"), 0o600); err == nil {
		t.Fatal("WriteDir through symlinked directory succeeded, want os.Root error")
	}
	if _, err := os.Stat(filepath.Join(outside, "pwn.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("outside file was written: stat err = %v", err)
	}
}

func TestRenameWithRetry(t *testing.T) {
	transient := errors.New("access denied")
	permanent := errors.New("permission permanently denied")
	isTransient := func(err error) bool { return errors.Is(err, transient) }

	// 1. Succeeds after transient failures.
	attempts := 0
	if err := renameWithRetry(func() error {
		attempts++
		if attempts < 3 {
			return transient
		}
		return nil
	}, isTransient, nil, 200*time.Millisecond); err != nil {
		t.Fatalf("renameWithRetry transient recovery = %v, want nil", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}

	// 2. Non-transient error fails immediately on first call.
	attempts = 0
	if err := renameWithRetry(func() error {
		attempts++
		return permanent
	}, isTransient, nil, 200*time.Millisecond); !errors.Is(err, permanent) {
		t.Fatalf("renameWithRetry permanent = %v, want %v", err, permanent)
	}
	if attempts != 1 {
		t.Fatalf("permanent attempts = %d, want 1", attempts)
	}

	// 3. Cancellation stops retries promptly.
	attempts = 0
	if err := renameWithRetry(func() error {
		attempts++
		return transient
	}, isTransient, func() error {
		return context.Canceled
	}, 200*time.Millisecond); !errors.Is(err, context.Canceled) {
		t.Fatalf("renameWithRetry cancelled = %v, want context.Canceled", err)
	}
	if attempts != 1 {
		t.Fatalf("cancelled attempts = %d, want 1", attempts)
	}

	// 4. Exhausted budget returns the last transient error.
	if err := renameWithRetry(func() error {
		return transient
	}, isTransient, nil, 15*time.Millisecond); !errors.Is(err, transient) {
		t.Fatalf("renameWithRetry exhausted = %v, want %v", err, transient)
	}
}
