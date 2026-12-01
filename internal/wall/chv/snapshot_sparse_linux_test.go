//go:build linux

package chv

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPunchZeroHolesPreservesDataAndReclaimsBlocks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "memory-ranges")

	// Build a 2 MiB file: 2 non-zero 4 KiB pages separated by ~2 MiB of zeroes.
	const totalBytes = 2 << 20
	want := make([]byte, totalBytes)
	copy(want[0:], bytes.Repeat([]byte{0xAB}, 4096))
	copy(want[totalBytes-4096:], bytes.Repeat([]byte{0xCD}, 4096))
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}

	beforeBlocks := fileAllocatedBlocks(t, path)
	if err := punchZeroHoles(context.Background(), path); err != nil {
		t.Fatalf("punchZeroHoles: %v", err)
	}
	afterBlocks := fileAllocatedBlocks(t, path)

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("punchZeroHoles altered file contents")
	}
	// On ext4/xfs/btrfs/tmpfs, punching ~2 MiB of zeroes reclaims blocks.
	if beforeBlocks > 512 && afterBlocks >= beforeBlocks {
		t.Fatalf("expected fewer allocated 512B blocks after hole punch: before=%d after=%d", beforeBlocks, afterBlocks)
	}
}

func TestPunchZeroHolesHonoursContextCancellation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "memory-ranges")
	if err := os.WriteFile(path, make([]byte, 2<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := punchZeroHoles(ctx, path); !errors.Is(err, context.Canceled) {
		t.Fatalf("punchZeroHoles(canceled) = %v, want context.Canceled", err)
	}
}

func fileAllocatedBlocks(t *testing.T, path string) int64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("stat_t unavailable")
	}
	return st.Blocks
}
