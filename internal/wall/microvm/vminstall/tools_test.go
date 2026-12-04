package vminstall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestEnsureToolsImageForHelperKeyedUpgradeAndShadowVT(t *testing.T) {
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
	wantPathA := microvm.ToolsImagePathForInputs(toolsDir, shaA, shaVTA, brand.VTBinary, 0)
	if recA.Path != wantPathA || recA.HelperSHA256 != shaA || recA.ShadowVTSHA256 != shaVTA {
		t.Fatalf("recA = %+v, want path=%s helper=%s vt=%s", recA, wantPathA, shaA, shaVTA)
	}
	if _, err := supply.VerifyRawVerity(recA.Path, recA.DataBlocks, recA.RootHash); err != nil {
		t.Fatalf("VerifyRawVerity(A): %v", err)
	}

	recB, err := EnsureToolsImageForHelper(ctx, helperB, ToolsBuildOptions{
		Dir:               toolsDir,
		AllowExt4Fallback: true,
	})
	if err != nil {
		t.Fatalf("EnsureToolsImageForHelper(B): %v", err)
	}
	wantPathB := microvm.ToolsImagePathForInputs(toolsDir, shaB, shaVTB, brand.VTBinary, 0)
	if recB.Path != wantPathB || recB.HelperSHA256 != shaB || recB.ShadowVTSHA256 != shaVTB {
		t.Fatalf("recB = %+v, want path=%s helper=%s vt=%s", recB, wantPathB, shaB, shaVTB)
	}
	if recB.RootHash == recA.RootHash {
		t.Fatalf("expected different verity root hashes for helper A and B")
	}
	if _, err := supply.VerifyRawVerity(recA.Path, recA.DataBlocks, recA.RootHash); err != nil {
		t.Fatalf("helper A tools image broken after helper B build: %v", err)
	}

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
	if recA2.Path == recA.Path {
		t.Fatalf("shadow-vt update overwrote existing path %s; want distinct content-keyed path", recA.Path)
	}
	if recA2.ShadowVTSHA256 != sha256HexBytes(vtBytesA2) || recA2.RootHash == recA.RootHash {
		t.Fatalf("expected new image after shadow-vt change: old=%+v new=%+v", recA, recA2)
	}
	if _, err := supply.VerifyRawVerity(recA.Path, recA.DataBlocks, recA.RootHash); err != nil {
		t.Fatalf("recA became invalid after shadow-vt rebuild: %v", err)
	}
	if _, err := supply.VerifyRawVerity(recA2.Path, recA2.DataBlocks, recA2.RootHash); err != nil {
		t.Fatalf("recA2 verify failed: %v", err)
	}

	recNoVT, err := EnsureToolsImageForHelper(ctx, helperA, ToolsBuildOptions{
		Dir:               toolsDir,
		AllowExt4Fallback: true,
		NoAutoShadowVT:    true,
	})
	if err != nil {
		t.Fatalf("EnsureToolsImageForHelper(NoAutoShadowVT): %v", err)
	}
	if want := microvm.ToolsImagePath(toolsDir, shaA); recNoVT.Path != want {
		t.Fatalf("NoAutoShadowVT path = %q, want %q", recNoVT.Path, want)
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
	recs := make([]microvm.ToolsRecord, workers)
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

	if _, err := EnsureToolsImageForHelper(ctx, "", ToolsBuildOptions{AllowExt4Fallback: true}); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("empty helper err = %v, want error with Try:", err)
	}

	missingHelper := filepath.Join(t.TempDir(), "missing-host")
	if _, err := EnsureToolsImageForHelper(ctx, missingHelper, ToolsBuildOptions{AllowExt4Fallback: true}); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("missing helper err = %v, want error with Try:", err)
	}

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

	toolsDir := filepath.Join(root, "locked-tools")
	sha, err := microvm.FileSHA256(helper)
	if err != nil {
		t.Fatal(err)
	}
	lockPath := microvm.ToolsImagePath(toolsDir, sha) + ".lock"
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

	// Oversized tools metadata sidecar (>1 MiB) is rejected by loadVerifiedToolsRecord.
	bigTools := filepath.Join(root, "big.erofs")
	if err := os.WriteFile(bigTools, []byte("tools"), 0o444); err != nil {
		t.Fatal(err)
	}
	bigJSON := append([]byte(`{"root_hash":"`+strings.Repeat("c", 64)+`","data_blocks":16,"path":"`), bytes.Repeat([]byte("a"), (1<<20)+64)...)
	bigJSON = append(bigJSON, []byte(`"}`)...)
	if err := os.WriteFile(bigTools+".json", bigJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadVerifiedToolsRecord(bigTools, bigTools+".json", strings.Repeat("a", 64), "", ToolsBuildOptions{}); ok {
		t.Fatal("loadVerifiedToolsRecord accepted oversized metadata file")
	}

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

func TestBuildToolsExt4HonoursMidFlightCancelAndRejectsNonRegularFile(t *testing.T) {
	root := t.TempDir()
	bigHelper := filepath.Join(root, "big-helper")
	if err := os.WriteFile(bigHelper, bytes.Repeat([]byte("X"), 16<<20), 0o755); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(root, "out.ext4")
	if err := os.WriteFile(outPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(1 * time.Millisecond)
		cancel()
	}()
	err := buildToolsExt4(ctx, bigHelper, "", "", 0, outPath)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("buildToolsExt4 mid-flight cancel = %v, want context.Canceled", err)
	}

	if runtime.GOOS != "windows" {
		fifo := filepath.Join(root, "helper.fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		start := time.Now()
		fifoErr := buildToolsExt4(context.Background(), fifo, "", "", 0, outPath)
		if fifoErr == nil || !strings.Contains(fifoErr.Error(), "not a regular file") {
			t.Fatalf("buildToolsExt4(FIFO) = %v, want non-regular error", fifoErr)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("buildToolsExt4(FIFO) blocked for %v", elapsed)
		}
	}
}

func TestBuildToolsEROFSBoundsStderrAndDescendantWaitDelay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell script test")
	}
	root := t.TempDir()
	helper := filepath.Join(root, "helper")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeMkfs := filepath.Join(root, "fake-mkfs.erofs")
	script := "#!/bin/sh\n(sleep 4) &\ndd if=/dev/zero bs=4096 count=40 2>/dev/null | tr '\\0' 'E' >&2\necho 'TAIL-MARKER' >&2\nexit 1\n"
	if err := os.WriteFile(fakeMkfs, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	err := buildToolsEROFS(ctx, fakeMkfs, helper, "", "", 0, filepath.Join(root, "out.erofs"))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("buildToolsEROFS succeeded on failing fake mkfs")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("buildToolsEROFS hung for %v on background stderr holder", elapsed)
	}
	if len(err.Error()) > microvm.MaxVMMStderrBytes+4096 {
		t.Fatalf("buildToolsEROFS error len = %d, want bounded near %d", len(err.Error()), microvm.MaxVMMStderrBytes)
	}
	if !strings.Contains(err.Error(), "TAIL-MARKER") {
		t.Fatalf("buildToolsEROFS stderr tail missing TAIL-MARKER")
	}
}
