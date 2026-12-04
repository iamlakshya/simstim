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
		script := fmt.Sprintf("#!/bin/sh\n/bin/sleep 20 &\necho $! > %q\necho 'boom' >&2\nexit 1\n", pidFile)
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
		if err := os.WriteFile(hangMkfs, []byte("#!/bin/sh\n/bin/sleep 10\n"), 0o755); err != nil {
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

func TestPublicToolsEntryPointsRejectFIFOAndPreserveCancellation(t *testing.T) {
	root := t.TempDir()
	fifo := filepath.Join(root, "helper.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	outPath := filepath.Join(root, "tools.erofs")
	toolsDir := filepath.Join(root, "tools")

	checkPromptErr := func(name string, fn func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- fn() }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("%s accepted FIFO", name)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("%s blocked on FIFO", name)
		}
	}

	checkPromptErr("BuildToolsImage", func() error {
		_, err := BuildToolsImage(context.Background(), fifo, outPath, ToolsBuildOptions{AllowExt4Fallback: true})
		return err
	})
	checkPromptErr("EnsureToolsImage", func() error {
		_, err := EnsureToolsImage(context.Background(), fifo, outPath, ToolsBuildOptions{AllowExt4Fallback: true})
		return err
	})
	checkPromptErr("EnsureToolsImageForHelper", func() error {
		_, err := EnsureToolsImageForHelper(context.Background(), fifo, ToolsBuildOptions{Dir: toolsDir, AllowExt4Fallback: true, NoAutoShadowVT: true})
		return err
	})

	// Cancelled BuildToolsImage with AllowExt4Fallback=true must not fall back to ext4 or append erofs-utils hint.
	helper := filepath.Join(root, "helper")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	slowMkfs := filepath.Join(root, "mkfs.erofs")
	if err := os.WriteFile(slowMkfs, []byte("#!/bin/sh\n/bin/sleep 10\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	_, err := BuildToolsImage(ctx, helper, outPath, ToolsBuildOptions{AllowExt4Fallback: true})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("BuildToolsImage cancelled err = %v, want context.DeadlineExceeded", err)
	}
	if strings.Contains(err.Error(), "ext4 fallback") || strings.Contains(err.Error(), "erofs-utils") {
		t.Fatalf("BuildToolsImage cancelled err = %q, must not fall back to ext4 or emit erofs-utils hint", err.Error())
	}
}
