package host

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestWriteFileAtomicSyncPropagatesDirSyncErrors(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires non-root Unix permission enforcement")
	}
	dir := filepath.Join(t.TempDir(), "writeonly")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "manifest.json")
	if err := writeFileAtomicSync(dst, []byte(`{"ok":true}`), 0o600, true, true); err == nil {
		t.Fatal("writeFileAtomicSync(syncDir=true) succeeded on 0300 directory, want dir sync error")
	}
}

func TestBoundedHostMetadataReadsRejectOversizedFiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	big := append([]byte(`{"pad":"`), bytes.Repeat([]byte("a"), maxHostMetaBytes+1024)...)
	big = append(big, []byte(`"}`)...)

	// 1. memory.json
	id := "meta2345"
	memPath := paths.MemorySnapshotMeta(id)
	if err := os.MkdirAll(filepath.Dir(memPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(memPath, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMemorySnapshotMeta(id); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("LoadMemorySnapshotMeta(oversized) = %v, want size-limit error", err)
	}

	// 2. lockdown.json (fails closed with error)
	lockPath := paths.LockdownFile()
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, big, 0o600); err != nil {
		t.Fatal(err)
	}
	enabled, err := hostLockdownState()
	if !enabled || err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("hostLockdownState(oversized) = (%v, %v), want (true, size-limit error)", enabled, err)
	}

	// 3. resource.json
	resPath := paths.ResourceStats(id)
	if err := os.MkdirAll(filepath.Dir(resPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resPath, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadResourceStats(id, time.Now()); ok {
		t.Fatal("ReadResourceStats(oversized) = ok, want false")
	}
}

func TestListSessionIDsPropagatesReadErrors(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires non-root Unix permission enforcement")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	sessDir := paths.SessionsDir()
	if err := os.MkdirAll(filepath.Join(sessDir, "abcd2345"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sessDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sessDir, 0o700) })

	if _, err := listSessionIDs(); err == nil {
		t.Fatal("listSessionIDs() on 0000 dir returned nil error")
	}
	if _, err := List(); err == nil {
		t.Fatal("List() on 0000 sessions dir returned nil error")
	}
	if _, err := ApplyHostLockdown(true); err == nil {
		t.Fatal("ApplyHostLockdown() on 0000 sessions dir returned nil error")
	}
	if _, err := PruneSessions(api.PruneArgs{DryRun: true}); err == nil {
		t.Fatal("PruneSessions() on 0000 sessions dir returned nil error")
	}
}
