//go:build unix

package image

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLoadLockRejectsFIFOWithoutBlocking(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "images.lock")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := LoadLock(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("LoadLock(fifo) err = %v, want non-regular-file error", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("LoadLock blocked on FIFO")
	}
}

func TestRunMkfsErofsCapsStderrAndPreservesExitDiagnostic(t *testing.T) {
	dir := t.TempDir()
	// Create a 2 MiB sparse regular file so writeAgentsTar hits EPIPE when fake mkfs exits early.
	big := filepath.Join(dir, "big-agent")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(2 << 20); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	plan, _, err := collectAgentsPlan(context.Background(), []AgentSource{{
		Kind:       "claude",
		BinaryName: "big-agent",
		BinaryPath: big,
	}}, 16<<20, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.close()

	// Fake mkfs.erofs: prints a marker plus >128 KiB to stderr and exits 1 without reading stdin.
	fakeMkfs := filepath.Join(dir, "fake-mkfs.erofs")
	script := "#!/bin/sh\n{ printf 'MKFS-FAIL-MARKER '; dd if=/dev/zero bs=1024 count=128 2>/dev/null | tr '\\0' 'E'; } >&2\nexit 1\n"
	if err := os.WriteFile(fakeMkfs, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(dir, "agents.erofs")
	err = runMkfsErofs(context.Background(), fakeMkfs, outPath, plan)
	if ie, ok := AsError(err); !ok || ie.Code != CodeAgentsDisk {
		t.Fatalf("runMkfsErofs err = %v, want %s", err, CodeAgentsDisk)
	}
	msg := err.Error()
	if !strings.Contains(msg, "MKFS-FAIL-MARKER") {
		t.Fatalf("runMkfsErofs error masked stderr diagnostic (likely EPIPE): %q", msg[:min(len(msg), 200)])
	}
	if !strings.Contains(msg, "... (truncated)") {
		t.Fatalf("runMkfsErofs error was not truncated at cap (len=%d)", len(msg))
	}
	if len(msg) > maxMkfsStderrBytes+256 {
		t.Fatalf("runMkfsErofs error len = %d, want <= %d", len(msg), maxMkfsStderrBytes+256)
	}
}

func TestPruneAgentsDisksSurfacesRemoveErrors(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory write permissions")
	}
	store := NewStore(t.TempDir())
	agentsDir := store.AgentsDir()
	if err := os.MkdirAll(agentsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Pre-create build.lock so PruneAgentsDisks can acquire it even when agentsDir is 0500.
	if err := os.WriteFile(filepath.Join(agentsDir, "build.lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(agentsDir, strings.Repeat("a", 64)+".img")
	if err := os.WriteFile(stale, []byte("stale"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(agentsDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(agentsDir, 0o700) })

	removed, err := store.PruneAgentsDisks(nil)
	if err == nil {
		t.Fatalf("PruneAgentsDisks(read-only dir) succeeded (removed=%v), want removal error", removed)
	}
	if len(removed) != 0 {
		t.Fatalf("PruneAgentsDisks reported removed=%v on failed remove", removed)
	}
}
