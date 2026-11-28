package chv

import (
	"context"
	"os"
	"path/filepath"
	"testing"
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
