//go:build unix

package vminstall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestBuildToolsEROFSKillsDescendantsAndEnforcesFallbackTimeout(t *testing.T) {
	t.Run("ordinary failure retires process-group descendants", func(t *testing.T) {
		root := t.TempDir()
		helper := filepath.Join(root, "helper")
		if err := os.WriteFile(helper, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		pidFile := filepath.Join(root, "descendant.pid")
		fakeMkfs := filepath.Join(root, "fake-mkfs.erofs")
		script := fmt.Sprintf("#!/bin/sh\nsleep 20 &\necho $! > %q\necho 'boom' >&2\nexit 1\n", pidFile)
		if err := os.WriteFile(fakeMkfs, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := buildToolsEROFS(ctx, fakeMkfs, helper, "", "", 0, filepath.Join(root, "out.erofs"))
		if err == nil {
			t.Fatal("buildToolsEROFS succeeded on failing fake mkfs")
		}
		raw, rerr := os.ReadFile(pidFile)
		if rerr != nil {
			t.Fatalf("read descendant pid: %v", rerr)
		}
		childPID, perr := strconv.Atoi(strings.TrimSpace(string(raw)))
		if perr != nil || childPID <= 1 {
			t.Fatalf("invalid descendant pid %q: %v", string(raw), perr)
		}
		t.Cleanup(func() { _ = syscall.Kill(childPID, syscall.SIGKILL) })

		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if kerr := syscall.Kill(childPID, 0); errors.Is(kerr, syscall.ESRCH) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("descendant pid=%d survived buildToolsEROFS exit", childPID)
	})

	t.Run("deadline-free context uses fallback timeout", func(t *testing.T) {
		origTimeout := toolsBuildFallbackTimeout
		toolsBuildFallbackTimeout = 150 * time.Millisecond
		t.Cleanup(func() { toolsBuildFallbackTimeout = origTimeout })

		root := t.TempDir()
		helper := filepath.Join(root, "helper")
		if err := os.WriteFile(helper, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		hangMkfs := filepath.Join(root, "hang-mkfs.erofs")
		if err := os.WriteFile(hangMkfs, []byte("#!/bin/sh\nsleep 10\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		err := buildToolsEROFS(context.Background(), hangMkfs, helper, "", "", 0, filepath.Join(root, "out.erofs"))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("buildToolsEROFS(context.Background()) err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("buildToolsEROFS took %v, want <= 2s under 150ms fallback timeout", elapsed)
		}
	})
}
