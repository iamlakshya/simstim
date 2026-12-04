//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestOSRuntimeOpsDirFSyncReturnsErrorOnClosedRoot(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = root.Close()
	if err := (osRuntimeOps{}).DirFSync(root); err == nil {
		t.Fatal("osRuntimeOps.DirFSync(closed root) returned nil, want error")
	}
}

func TestOSRuntimeOpsRemoveCgroupReturnsErrorsAndIgnoresMissing(t *testing.T) {
	dir := t.TempDir()
	cg := filepath.Join(dir, "slot-cg")
	if err := os.Mkdir(cg, 0o750); err != nil {
		t.Fatal(err)
	}
	// Non-empty directory triggers ENOTEMPTY.
	if err := os.WriteFile(filepath.Join(cg, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(cg)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)

	if err := (osRuntimeOps{}).RemoveCgroup(cg, st.Dev, st.Ino); err == nil {
		t.Fatal("RemoveCgroup on non-empty dir returned nil, want ENOTEMPTY error")
	}
	// Wrong inode must return identity mismatch error.
	if err := (osRuntimeOps{}).RemoveCgroup(cg, st.Dev, st.Ino+999); !errors.Is(err, errCgroupIdentityMismatch) {
		t.Fatalf("RemoveCgroup wrong inode = %v, want errCgroupIdentityMismatch", err)
	}
	// Empty dir removes cleanly, and a second call on missing dir returns nil.
	if err := os.Remove(filepath.Join(cg, "keep")); err != nil {
		t.Fatal(err)
	}
	if err := (osRuntimeOps{}).RemoveCgroup(cg, st.Dev, st.Ino); err != nil {
		t.Fatalf("RemoveCgroup empty dir: %v", err)
	}
	if err := (osRuntimeOps{}).RemoveCgroup(cg, st.Dev, st.Ino); err != nil {
		t.Fatalf("RemoveCgroup missing dir: %v", err)
	}
}

func TestRunBoundedMkfsCapsOutputAndKillsProcessGroup(t *testing.T) {
	dir := t.TempDir()
	// 1. Noisy script writing >128 KiB is capped at maxMkfsOutputBytes.
	noisy := filepath.Join(dir, "noisy.sh")
	if err := os.WriteFile(noisy, []byte("#!/bin/sh\ndd if=/dev/zero bs=1024 count=128 2>/dev/null | tr '\\0' 'A'\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := runBoundedMkfs(context.Background(), noisy)
	if err == nil {
		t.Fatal("expected error from noisy script")
	}
	if len(out) > maxMkfsOutputBytes {
		t.Fatalf("output len = %d, exceeds cap %d", len(out), maxMkfsOutputBytes)
	}

	// 2. Script with background child holding stdout open finishes promptly on cancel.
	hang := filepath.Join(dir, "hang.sh")
	if err := os.WriteFile(hang, []byte("#!/bin/sh\nsleep 30 &\nsleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = runBoundedMkfs(ctx, hang)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error from hanging script")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("runBoundedMkfs hung for %v after timeout (descendant pipe leak)", elapsed)
	}
}
