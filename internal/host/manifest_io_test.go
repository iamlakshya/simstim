package host

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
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

// TestManifestKnownFieldsPreserveLastRefsAndLeftOnLaptop verifies Agy #1 / Codex #6:
// LastRefs and LeftOnLaptop are recognized known fields so load->modify->save
// updates and clears them instead of reverting to stale m.extra values, while
// genuine unknown fields remain preserved.
func TestManifestKnownFieldsPreserveLastRefsAndLeftOnLaptop(t *testing.T) {
	home := testhome.TempDir(t, "mkwn-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	const id = "mkwn2345"
	raw := `{
  "schema": 1,
  "id": "mkwn2345",
  "name": "known-test",
  "last_refs": {"HEAD": "1111111111111111111111111111111111111111"},
  "left_on_laptop": ["~/.ssh/id_ed25519"],
  "future_v2_field": {"keep": true}
}`
	p := paths.Manifest(id)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	m, err := LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	m.LastRefs = map[string]string{"HEAD": "2222222222222222222222222222222222222222"}
	m.LeftOnLaptop = nil
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	reloaded, err := LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.LastRefs["HEAD"]; got != "2222222222222222222222222222222222222222" {
		t.Fatalf("LastRefs[HEAD] = %q, want updated OID", got)
	}
	if len(reloaded.LeftOnLaptop) != 0 {
		t.Fatalf("LeftOnLaptop = %v, want cleared", reloaded.LeftOnLaptop)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["future_v2_field"]; !ok {
		t.Fatalf("unknown field dropped on save: %s", b)
	}
}

// TestLoadManifestPathRejectsOversizedAndSaveToCleansTemp verifies Codex #17
// (manifest read cap) and Agy #9 / Codex #20 (SaveTo cleans temp file on rename
// failure).
func TestLoadManifestPathRejectsOversizedAndSaveToCleansTemp(t *testing.T) {
	home := testhome.TempDir(t, "mlim-")
	bigPath := filepath.Join(home, "big.json")
	f, err := os.Create(bigPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxManifestBytes + 128); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := LoadManifestPath(bigPath); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("LoadManifestPath(oversized) = %v, want exceeds limit error", err)
	}

	// Block SaveTo target with a non-empty directory so os.Rename fails.
	dstDir := filepath.Join(home, "save-target")
	target := filepath.Join(dstDir, "manifest.json")
	if err := os.MkdirAll(filepath.Join(target, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	m := &Manifest{Schema: 1, ID: "svcl2345", Name: "save-clean"}
	if err := m.SaveTo(target); err == nil {
		t.Fatal("SaveTo(existing directory) unexpectedly succeeded")
	}
	entries, err := os.ReadDir(dstDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			t.Fatalf("SaveTo leaked temp file %q after rename failure", e.Name())
		}
	}
}

func TestManifestPreservesPlacementFieldsInInfo(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	id := NewID()
	now := time.Now().UTC()
	m := &Manifest{
		Schema:      1,
		ID:          id,
		Name:        "auto-demo",
		CreatedAt:   now,
		HostVersion: version.Version,
		Agent:       AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:         home,
		Run:         Runtime{Socket: paths.Socket(id), BootID: BootID()},
		Status:      Status{State: StateIdle, Since: now},
		PlacedBy:    "auto",
		PlaceReason: "awake, image cached, most room",
	}
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := LoadManifest(id)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if loaded.PlacedBy != "auto" || loaded.PlaceReason != "awake, image cached, most room" {
		t.Fatalf("loaded placement = (%q, %q)", loaded.PlacedBy, loaded.PlaceReason)
	}
	info := infoFrom(loaded, false)
	if info.PlacedBy != "auto" || info.PlaceReason != "awake, image cached, most room" {
		t.Fatalf("infoFrom placement = (%q, %q)", info.PlacedBy, info.PlaceReason)
	}
}
