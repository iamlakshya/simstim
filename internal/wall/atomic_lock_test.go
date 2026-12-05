package wall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestLockFileSharedExclusiveAndCancel(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "nested", "test.lock")
	unlock, err := LockFile(context.Background(), lockPath, true)
	if err != nil {
		t.Fatalf("LockFile(exclusive): %v", err)
	}
	tctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := LockFile(tctx, lockPath, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("contended LockFile(shared) = %v, want context.DeadlineExceeded", err)
	}
	unlock()

	s1, err := LockFile(context.Background(), lockPath, false)
	if err != nil {
		t.Fatalf("first LockFile(shared): %v", err)
	}
	s2, err := LockFile(context.Background(), lockPath, false)
	if err != nil {
		t.Fatalf("second LockFile(shared): %v", err)
	}
	s1()
	s2()
}

func TestWriteFileAtomicConfinedToRoot(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "state.json")
	if err := WriteFileAtomic(dst, []byte("first\n"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic(first): %v", err)
	}
	if err := WriteFileAtomic(dst, []byte("second\n"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic(second): %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "second\n" {
		t.Fatalf("ReadFile(%s) = (%q, %v), want (%q, nil)", dst, got, err, "second\n")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(dst)
		if err != nil {
			t.Fatalf("Stat(%s): %v", dst, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %o, want 0600", fi.Mode().Perm())
		}
	}

	// os.Root must refuse writes through a symlinked directory escaping dir.
	if runtime.GOOS != "windows" {
		outside := t.TempDir()
		linkDir := filepath.Join(dir, "escape")
		if err := os.Symlink(outside, linkDir); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		if err := WriteDirFileAtomic(dir, filepath.Join("escape", "pwn.txt"), []byte("bad"), 0o600); err == nil {
			t.Fatal("WriteDirFileAtomic through symlinked dir succeeded, want os.Root error")
		}
	}
}
