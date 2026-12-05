package microvm

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEnsureSessionDiskFromDirPopulatesExt4WithoutRoot(t *testing.T) {
	mkfs, err := FindMkfsExt4(nil, nil)
	if err != nil {
		t.Skipf("mkfs.ext4 not available: %v", err)
	}
	tmp := t.TempDir()
	src := filepath.Join(tmp, "root")
	if err := os.MkdirAll(filepath.Join(src, "work", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "work", "sub", "hello.txt"), []byte("mirror payload\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskPath := filepath.Join(tmp, "disk.img")
	created, err := EnsureSessionDiskFromDir(context.Background(), diskPath, MinSessionDiskBytes, src, mkfs)
	if err != nil {
		t.Fatalf("EnsureSessionDiskFromDir: %v", err)
	}
	if !created {
		t.Fatal("expected created=true on first call")
	}
	fi, err := os.Stat(diskPath)
	if err != nil {
		t.Fatalf("stat disk: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("disk mode = %o, want 0600", fi.Mode().Perm())
	}
	if fi.Size() != MinSessionDiskBytes {
		t.Fatalf("disk size = %d, want %d", fi.Size(), MinSessionDiskBytes)
	}

	// Second call via EnsureSessionDisk must leave existing disk untouched.
	created2, err := EnsureSessionDisk(context.Background(), diskPath, MinSessionDiskBytes, mkfs)
	if err != nil {
		t.Fatalf("second EnsureSessionDisk: %v", err)
	}
	if created2 {
		t.Fatal("expected created=false when disk already exists")
	}
}

func TestEnsureSessionDiskConcurrentFormatsOnceAndNeverOverwrites(t *testing.T) {
	mkfs, err := FindMkfsExt4(nil, nil)
	if err != nil {
		t.Skipf("mkfs.ext4 not available: %v", err)
	}
	tmp := t.TempDir()
	diskPath := filepath.Join(tmp, "disk.img")

	var formats atomic.Int32
	origHook := beforeFormatSessionDiskHook
	beforeFormatSessionDiskHook = func(string) {
		formats.Add(1)
		time.Sleep(60 * time.Millisecond)
	}
	t.Cleanup(func() { beforeFormatSessionDiskHook = origHook })

	const workers = 6
	var createdCount atomic.Int32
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
			created, err := EnsureSessionDisk(ctx, diskPath, MinSessionDiskBytes, mkfs)
			errs[idx] = err
			if created {
				createdCount.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d failed: %v", i, err)
		}
	}
	if got := formats.Load(); got != 1 {
		t.Fatalf("concurrent disk creation formatted %d times, want 1", got)
	}
	if got := createdCount.Load(); got != 1 {
		t.Fatalf("concurrent disk creation returned created=true %d times, want 1", got)
	}
}

func TestVerifySessionDiskCapSparseAllocatedBytes(t *testing.T) {
	mkfs, err := FindMkfsExt4(nil, nil)
	if err != nil {
		t.Skip("mkfs.ext4 not available")
	}
	disk := filepath.Join(t.TempDir(), "disk.img")
	const capBytes = 32 << 20
	created, err := EnsureSessionDisk(context.Background(), disk, capBytes, mkfs)
	if err != nil || !created {
		t.Fatalf("EnsureSessionDisk = (%v, %v)", created, err)
	}
	alloc, apparent, err := VerifySessionDiskCap(disk, capBytes)
	if err != nil {
		t.Fatalf("VerifySessionDiskCap: %v", err)
	}
	if apparent != capBytes {
		t.Fatalf("apparent = %d, want %d", apparent, capBytes)
	}
	if alloc <= 0 || alloc >= capBytes {
		t.Fatalf("sparse ext4 allocated bytes = %d, expected >0 and < %d", alloc, capBytes)
	}
	if _, _, err := VerifySessionDiskCap(disk, 1024); err == nil {
		t.Fatal("VerifySessionDiskCap succeeded with cap smaller than disk")
	}
}

func TestEnsureSessionDiskFromDirBoundsDescendantOnTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell script test")
	}
	tmp := t.TempDir()
	fakeMkfs := filepath.Join(tmp, "fake-mkfs.ext4")
	// Spawns a descendant holding output open and sleeps past ctx deadline.
	script := "#!/bin/sh\n(sleep 20) &\nsleep 20\n"
	if err := os.WriteFile(fakeMkfs, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := EnsureSessionDiskFromDir(ctx, filepath.Join(tmp, "disk.img"), MinSessionDiskBytes, "", fakeMkfs)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("EnsureSessionDiskFromDir succeeded despite timed-out fake mkfs.ext4")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("EnsureSessionDiskFromDir took %v past 150ms deadline", elapsed)
	}
}
