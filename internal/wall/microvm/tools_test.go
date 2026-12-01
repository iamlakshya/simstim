package microvm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall"
)

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestEnsureToolsImageForHelperKeyedUpgradeAndShadowVT(t *testing.T) {
	// Hide mkfs.erofs so the test uses the pure-Go ext4 fallback deterministically.
	t.Setenv("PATH", t.TempDir())
	root := t.TempDir()
	toolsDir := filepath.Join(root, "tools")

	dirA := filepath.Join(root, "bin", "vA")
	dirB := filepath.Join(root, "bin", "vB")
	for _, d := range []string{dirA, dirB} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	helperA := filepath.Join(dirA, brand.HostBinary)
	vtA := filepath.Join(dirA, brand.VTBinary)
	helperB := filepath.Join(dirB, brand.HostBinary)
	vtB := filepath.Join(dirB, brand.VTBinary)

	bytesA := []byte("#!/bin/sh\necho helper-A\n")
	vtBytesA := []byte("#!/bin/sh\necho vt-A\n")
	bytesB := []byte("#!/bin/sh\necho helper-B-upgraded\n")
	vtBytesB := []byte("#!/bin/sh\necho vt-B-upgraded\n")
	for p, b := range map[string][]byte{
		helperA: bytesA,
		vtA:     vtBytesA,
		helperB: bytesB,
		vtB:     vtBytesB,
	} {
		if err := os.WriteFile(p, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	shaA := sha256HexBytes(bytesA)
	shaVTA := sha256HexBytes(vtBytesA)
	shaB := sha256HexBytes(bytesB)
	shaVTB := sha256HexBytes(vtBytesB)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	recA, err := EnsureToolsImageForHelper(ctx, helperA, ToolsBuildOptions{
		Dir:               toolsDir,
		AllowExt4Fallback: true,
	})
	if err != nil {
		t.Fatalf("EnsureToolsImageForHelper(A): %v", err)
	}
	wantPathA := filepath.Join(toolsDir, "tools-"+shaA+".erofs")
	if recA.Path != wantPathA || recA.HelperSHA256 != shaA || recA.ShadowVTSHA256 != shaVTA {
		t.Fatalf("recA = %+v, want path=%s helper=%s vt=%s", recA, wantPathA, shaA, shaVTA)
	}
	if _, err := supply.VerifyRawVerity(recA.Path, recA.DataBlocks, recA.RootHash); err != nil {
		t.Fatalf("VerifyRawVerity(A): %v", err)
	}

	// Upgrading to helper B writes a separate tools-<shaB>.erofs without
	// disturbing tools-<shaA>.erofs (running sessions on A stay intact).
	recB, err := EnsureToolsImageForHelper(ctx, helperB, ToolsBuildOptions{
		Dir:               toolsDir,
		AllowExt4Fallback: true,
	})
	if err != nil {
		t.Fatalf("EnsureToolsImageForHelper(B): %v", err)
	}
	wantPathB := filepath.Join(toolsDir, "tools-"+shaB+".erofs")
	if recB.Path != wantPathB || recB.HelperSHA256 != shaB || recB.ShadowVTSHA256 != shaVTB {
		t.Fatalf("recB = %+v, want path=%s helper=%s vt=%s", recB, wantPathB, shaB, shaVTB)
	}
	if recB.RootHash == recA.RootHash {
		t.Fatalf("expected different verity root hashes for helper A and B")
	}
	if _, err := supply.VerifyRawVerity(recA.Path, recA.DataBlocks, recA.RootHash); err != nil {
		t.Fatalf("helper A tools image broken after helper B build: %v", err)
	}

	// Changing sibling shadow-vt next to helper A triggers an atomic rebuild.
	vtBytesA2 := []byte("#!/bin/sh\necho vt-A-v2\n")
	if err := os.WriteFile(vtA, vtBytesA2, 0o755); err != nil {
		t.Fatal(err)
	}
	recA2, err := EnsureToolsImageForHelper(ctx, helperA, ToolsBuildOptions{
		Dir:               toolsDir,
		AllowExt4Fallback: true,
	})
	if err != nil {
		t.Fatalf("EnsureToolsImageForHelper(A after vt update): %v", err)
	}
	if recA2.ShadowVTSHA256 != sha256HexBytes(vtBytesA2) || recA2.RootHash == recA.RootHash {
		t.Fatalf("expected rebuild after shadow-vt change: old=%+v new=%+v", recA, recA2)
	}
}

func TestEnsureToolsImageForHelperParallelLockBuildsOnce(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	root := t.TempDir()
	toolsDir := filepath.Join(root, "tools")
	helper := filepath.Join(root, brand.HostBinary)
	if err := os.WriteFile(helper, []byte("#!/bin/sh\necho parallel-helper\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	var builds atomic.Int32
	origHook := beforeBuildToolsHook
	beforeBuildToolsHook = func(string) {
		builds.Add(1)
		time.Sleep(60 * time.Millisecond)
	}
	t.Cleanup(func() { beforeBuildToolsHook = origHook })

	const workers = 8
	recs := make([]ToolsRecord, workers)
	errs := make([]error, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			recs[idx], errs[idx] = EnsureToolsImageForHelper(ctx, helper, ToolsBuildOptions{
				Dir:               toolsDir,
				AllowExt4Fallback: true,
			})
		}(i)
	}
	close(start)
	wg.Wait()

	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d failed: %v", i, errs[i])
		}
		if recs[i].RootHash != recs[0].RootHash || recs[i].SHA256 != recs[0].SHA256 {
			t.Fatalf("worker %d record mismatch: %+v vs %+v", i, recs[i], recs[0])
		}
	}
	if got := builds.Load(); got != 1 {
		t.Fatalf("parallel launches built tools image %d times, want 1", got)
	}

	// Second wave of parallel calls hits the verified cache without rebuilding.
	var wg2 sync.WaitGroup
	for range 4 {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if _, err := EnsureToolsImageForHelper(ctx, helper, ToolsBuildOptions{
				Dir:               toolsDir,
				AllowExt4Fallback: true,
			}); err != nil {
				t.Errorf("cached EnsureToolsImageForHelper: %v", err)
			}
		}()
	}
	wg2.Wait()
	if got := builds.Load(); got != 1 {
		t.Fatalf("cached parallel calls rebuilt tools image: builds=%d, want 1", got)
	}
}

func TestEnsureToolsImageForHelperErrorsExplainWhyAndHowToFix(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Empty helper path.
	if _, err := EnsureToolsImageForHelper(ctx, "", ToolsBuildOptions{AllowExt4Fallback: true}); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("empty helper err = %v, want error with Try:", err)
	}

	// 2. Non-existent helper path.
	missingHelper := filepath.Join(t.TempDir(), "missing-host")
	if _, err := EnsureToolsImageForHelper(ctx, missingHelper, ToolsBuildOptions{AllowExt4Fallback: true}); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("missing helper err = %v, want error with Try:", err)
	}

	// 3. Unwritable destination (parent path is a regular file).
	root := t.TempDir()
	helper := filepath.Join(root, brand.HostBinary)
	if err := os.WriteFile(helper, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(root, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureToolsImageForHelper(ctx, helper, ToolsBuildOptions{
		Dir:               filepath.Join(blocker, "tools"),
		AllowExt4Fallback: true,
	}); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("unwritable dir err = %v, want error with Try:", err)
	}

	// 4. Context timeout while another caller holds the exclusive lock.
	toolsDir := filepath.Join(root, "locked-tools")
	sha, err := FileSHA256(helper)
	if err != nil {
		t.Fatal(err)
	}
	lockPath := ToolsImagePath(toolsDir, sha) + ".lock"
	unlock, err := wall.LockFile(ctx, lockPath, true)
	if err != nil {
		t.Fatalf("wall.LockFile: %v", err)
	}
	defer unlock()

	shortCtx, shortCancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer shortCancel()
	if _, err := EnsureToolsImageForHelper(shortCtx, helper, ToolsBuildOptions{
		Dir:               toolsDir,
		AllowExt4Fallback: true,
	}); err == nil || !strings.Contains(err.Error(), "lock") || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("lock timeout err = %v, want lock error with Try:", err)
	}

	// 5. Explicit failing mkfs.erofs reports stderr and Try: hint even when
	// exiting immediately before draining stdin (both small and >pipe-buffer helpers).
	if runtime.GOOS != "windows" {
		badMkfs := filepath.Join(root, "bad-mkfs.erofs")
		if err := os.WriteFile(badMkfs, []byte("#!/bin/sh\necho 'unsupported option --tar' >&2\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		largeHelper := filepath.Join(root, "large-"+brand.HostBinary)
		if err := os.WriteFile(largeHelper, bytes.Repeat([]byte("A"), 256<<10), 0o755); err != nil {
			t.Fatal(err)
		}
		for i, h := range []string{helper, largeHelper} {
			if _, err := EnsureToolsImageForHelper(ctx, h, ToolsBuildOptions{
				Dir:               filepath.Join(root, "bad-mkfs-out"),
				MkfsErofs:         badMkfs,
				AllowExt4Fallback: true,
			}); err == nil || !strings.Contains(err.Error(), "unsupported option --tar") || !strings.Contains(err.Error(), "Try:") {
				t.Fatalf("explicit bad mkfs[%d] err = %v, want stderr + Try:", i, err)
			}
		}
	}
}
