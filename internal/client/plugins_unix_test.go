//go:build !windows

package client

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestDiscoverPluginsRejectsNonRegularExecutableFiles(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, brand.Name+"-pipe")
	if err := syscall.Mkfifo(fifoPath, 0o755); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	if err := os.Chmod(fifoPath, 0o755); err != nil {
		t.Fatal(err)
	}
	realPlugin := writeFakePlugin(t, dir, brand.Name+"-real", 0o755)
	linkTarget := writeFakePlugin(t, t.TempDir(), "linked-plugin", 0o755)
	linkPlugin := filepath.Join(dir, brand.Name+"-linked")
	if err := os.Symlink(linkTarget, linkPlugin); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	got := DiscoverPlugins(dir, "", nil)
	names := make([]string, 0, len(got))
	for _, p := range got {
		names = append(names, p.Name)
	}
	if len(names) != 2 || names[0] != "linked" || names[1] != "real" {
		t.Fatalf("DiscoverPlugins = %v (real=%s), want [linked real] without FIFO", names, realPlugin)
	}
}
