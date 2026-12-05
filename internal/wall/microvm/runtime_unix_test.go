//go:build unix

package microvm

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestReadBoundedMetadataRejectsFIFOWithoutBlocking(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	dir := t.TempDir()
	toolsPath := filepath.Join(dir, "tools.erofs")
	if err := os.WriteFile(toolsPath, []byte("tools"), 0o444); err != nil {
		t.Fatal(err)
	}
	fifoSidecar := toolsPath + ".json"
	if err := syscall.Mkfifo(fifoSidecar, 0o600); err != nil {
		t.Fatalf("mkfifo sidecar: %v", err)
	}

	rtDir := paths.ArtefactsRuntimeDir()
	if err := os.MkdirAll(rtDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fifoLabel := filepath.Join(rtDir, "fifo-rt.json")
	if err := syscall.Mkfifo(fifoLabel, 0o600); err != nil {
		t.Fatalf("mkfifo label: %v", err)
	}

	checkPrompt := func(name string, fn func()) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			fn()
		}()
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("%s blocked on FIFO", name)
		}
	}

	checkPrompt("ReadBoundedMetadataFile", func() {
		if _, err := ReadBoundedMetadataFile(fifoSidecar); err == nil {
			t.Error("ReadBoundedMetadataFile accepted FIFO")
		}
	})
	checkPrompt("ReadToolsSidecar", func() {
		if _, ok := ReadToolsSidecar(toolsPath); ok {
			t.Error("ReadToolsSidecar accepted FIFO sidecar")
		}
	})
	checkPrompt("ResolveStoredLabel", func() {
		if _, ok := ResolveStoredLabel("fifo-rt", func(r api.StoredRuntimeLabel, _ string) (string, bool) {
			return r.Runtime, true
		}); ok {
			t.Error("ResolveStoredLabel accepted FIFO label")
		}
	})
}
