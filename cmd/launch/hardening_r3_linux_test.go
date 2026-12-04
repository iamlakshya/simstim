//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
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

	// 3. Normal exit with a surviving descendant holding stdout open is reaped
	// cleanly by ProcessGuard without hitting exec.ErrWaitDelay, and runs with
	// only the restricted PATH environment.
	t.Setenv("SHOULD_NOT_LEAK", "secret")
	envAndChild := filepath.Join(dir, "env_child.sh")
	script := "#!/bin/sh\nsleep 30 &\nprintf 'PATH=%s LEAK=%s\\n' \"$PATH\" \"${SHOULD_NOT_LEAK:-}\"\nexit 0\n"
	if err := os.WriteFile(envAndChild, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	out, err = runBoundedMkfs(context.Background(), envAndChild)
	if err != nil {
		t.Fatalf("runBoundedMkfs(normal exit with descendant) = %v (out=%q), want nil", err, out)
	}
	if out != "PATH=/usr/sbin:/sbin:/usr/bin:/bin LEAK=\n" {
		t.Fatalf("runBoundedMkfs env output = %q, want restricted PATH without leaked vars", out)
	}

	// 4. Pre-cancelled context returns context.Canceled without running the binary.
	marker := filepath.Join(dir, "should-not-run")
	touch := filepath.Join(dir, "touch.sh")
	if err := os.WriteFile(touch, []byte("#!/bin/sh\necho ran > "+marker+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if _, err := runBoundedMkfs(cctx, touch); !errors.Is(err, context.Canceled) {
		t.Fatalf("runBoundedMkfs(canceled) = %v, want context.Canceled", err)
	}
	if _, serr := os.Stat(marker); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("runBoundedMkfs executed binary despite pre-cancelled context (stat=%v)", serr)
	}
}

func TestCloneOrCopyReflinkValidatesExactSize(t *testing.T) {
	orig := ioctlFileCloneFn
	t.Cleanup(func() { ioctlFileCloneFn = orig })

	cases := []struct {
		name      string
		dstSize   int64
		wantSize  int64
		maxBytes  int64
		wantErrIs error
		wantSub   string
	}{
		{name: "shorter than wantSize with max", dstSize: 512, wantSize: 4096, maxBytes: 8192, wantErrIs: io.ErrUnexpectedEOF},
		{name: "shorter than wantSize without max", dstSize: 512, wantSize: 4096, maxBytes: 0, wantErrIs: io.ErrUnexpectedEOF},
		{name: "grew past wantSize under max", dstSize: 6144, wantSize: 4096, maxBytes: 8192, wantSub: "grew while cloning"},
		{name: "grew past maxBytes", dstSize: 9000, wantSize: 4096, maxBytes: 8192, wantSub: "exceeds maximum"},
		{name: "exact match with max", dstSize: 4096, wantSize: 4096, maxBytes: 8192},
		{name: "exact match without max", dstSize: 4096, wantSize: 4096, maxBytes: 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src, err := os.CreateTemp(dir, "src-*")
			if err != nil {
				t.Fatal(err)
			}
			defer src.Close()
			dst, err := os.CreateTemp(dir, "dst-*")
			if err != nil {
				t.Fatal(err)
			}
			defer dst.Close()
			if err := dst.Truncate(tc.dstSize); err != nil {
				t.Fatal(err)
			}
			ioctlFileCloneFn = func(int, int) error { return nil }

			err = (osRuntimeOps{}).CloneOrCopy(context.Background(), src, dst, tc.wantSize, tc.maxBytes)
			switch {
			case tc.wantErrIs != nil:
				if !errors.Is(err, tc.wantErrIs) {
					t.Fatalf("CloneOrCopy = %v, want errors.Is(_, %v)", err, tc.wantErrIs)
				}
			case tc.wantSub != "":
				if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("CloneOrCopy = %v, want substring %q", err, tc.wantSub)
				}
			case err != nil:
				t.Fatalf("CloneOrCopy unexpected error: %v", err)
			}
		})
	}
}
