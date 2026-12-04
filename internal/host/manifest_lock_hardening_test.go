package host

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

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

// TestValidateMemorySnapshotRejectsEmptyMetadataFields verifies Agy #8: missing
// or zero fields in memory.json fail validation whenever expect supplies them.
func TestValidateMemorySnapshotRejectsEmptyMetadataFields(t *testing.T) {
	home := testhome.TempDir(t, "mvld-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	const id = "mvld2345"
	snapDir := paths.MemorySnapshotDir(id)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"config.json", "state.json", "memory-ranges"} {
		if err := os.WriteFile(filepath.Join(snapDir, name), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fullMeta := MemorySnapshotMeta{
		Version:       MemorySnapshotSchemaVersion,
		Driver:        chv.DriverName,
		Runtime:       "chv-v55.0",
		ToolsRootHash: strings.Repeat("a", 64),
		ImageRootHash: strings.Repeat("b", 64),
		AgentsDigest:  strings.Repeat("c", 64),
		CPUs:          2,
		MemoryBytes:   1 << 30,
		VsockSocket:   "/tmp/v.sock",
	}
	expect := MemorySnapshotExpect{
		Driver:        fullMeta.Driver,
		Runtime:       fullMeta.Runtime,
		ToolsRootHash: fullMeta.ToolsRootHash,
		ImageRootHash: fullMeta.ImageRootHash,
		AgentsDigest:  fullMeta.AgentsDigest,
		CPUs:          fullMeta.CPUs,
		MemoryBytes:   fullMeta.MemoryBytes,
		VsockSocket:   fullMeta.VsockSocket,
	}

	cases := []struct {
		name  string
		clear func(*MemorySnapshotMeta)
	}{
		{"empty_runtime", func(m *MemorySnapshotMeta) { m.Runtime = "" }},
		{"empty_tools_hash", func(m *MemorySnapshotMeta) { m.ToolsRootHash = "" }},
		{"empty_image_hash", func(m *MemorySnapshotMeta) { m.ImageRootHash = "" }},
		{"empty_agents_digest", func(m *MemorySnapshotMeta) { m.AgentsDigest = "" }},
		{"zero_cpus", func(m *MemorySnapshotMeta) { m.CPUs = 0 }},
		{"zero_memory", func(m *MemorySnapshotMeta) { m.MemoryBytes = 0 }},
		{"empty_vsock", func(m *MemorySnapshotMeta) { m.VsockSocket = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			meta := fullMeta
			tc.clear(&meta)
			if err := writeMemorySnapshotMeta(id, meta); err != nil {
				t.Fatal(err)
			}
			if _, why, ok := ValidateMemorySnapshot(id, expect); ok || why == "" {
				t.Fatalf("ValidateMemorySnapshot accepted %s: why=%q ok=%v", tc.name, why, ok)
			}
		})
	}
}

// TestLockSessionValidatesIDChecksInodeAndDistinguishesCancel verifies Agy #13.
func TestLockSessionValidatesIDChecksInodeAndDistinguishesCancel(t *testing.T) {
	home := testhome.TempDir(t, "lcks-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))

	var pe *proto.Error
	if _, err := LockSession("../escape"); !errors.As(err, &pe) || pe.Code != "not_found" {
		t.Fatalf("LockSession(invalid id) = %v, want not_found", err)
	}

	const id = "lcks2345"
	sessDir := paths.SessionDir(id)
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	unlock1, err := LockSession(id)
	if err != nil {
		t.Fatalf("initial LockSession: %v", err)
	}
	// Replace op.lock inode while unlock1 holds the old inode, then release
	// unlock1 while a waiter tries to acquire the lock: waiter must lock the
	// current pathname inode, not the unlinked one.
	lockPath := filepath.Join(sessDir, lockFile)
	if err := os.Remove(lockPath); err != nil {
		unlock1()
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		unlock1()
		t.Fatal(err)
	}
	unlock2, err := LockSessionWait(id, 200*time.Millisecond)
	if err != nil {
		unlock1()
		t.Fatalf("LockSessionWait on recreated inode: %v", err)
	}
	// While unlock2 holds the live pathname inode, a third non-waiting lock must
	// see busy.
	if _, err := LockSession(id); !errors.As(err, &pe) || pe.Code != "busy" {
		unlock2()
		unlock1()
		t.Fatalf("concurrent LockSession = %v, want busy", err)
	}
	unlock2()
	unlock1()

	// lockArtefact must distinguish context.Canceled from timeout.
	if err := os.MkdirAll(paths.ArtefactsIncomingDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("a", 64)
	hold, err := lockArtefact(context.Background(), sha)
	if err != nil {
		t.Fatalf("hold lockArtefact: %v", err)
	}
	defer hold()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = lockArtefact(ctx, sha)
	if err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("lockArtefact(canceled) = %v, want cancelled message", err)
	}
}

// TestListSessionIDsUnusedIDCapAndBoundedUnitReads verifies Agy #19.
func TestListSessionIDsUnusedIDCapAndBoundedUnitReads(t *testing.T) {
	home := testhome.TempDir(t, "lcap-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))

	if err := (&Manifest{Schema: 1, ID: "good2345", Name: "good"}).Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(paths.SessionsDir(), "not-a-valid-id"), 0o700); err != nil {
		t.Fatal(err)
	}
	ids, err := listSessionIDs()
	if err != nil {
		t.Fatalf("listSessionIDs() err = %v", err)
	}
	if len(ids) != 1 || ids[0] != "good2345" {
		t.Fatalf("listSessionIDs() = %v, want [good2345]", ids)
	}

	// unusedID must terminate even if drawID collides indefinitely.
	oldDraw := drawID
	drawID = func() string { return "good2345" }
	t.Cleanup(func() { drawID = oldDraw })
	got := unusedID()
	if got == "" || got == "good2345" {
		t.Fatalf("unusedID() = %q, want fresh non-colliding ID", got)
	}

	// helpersInUse caps systemd unit file reads at maxSystemdUnitBytes.
	uDir := unitDir()
	if err := os.MkdirAll(uDir, 0o700); err != nil {
		t.Fatal(err)
	}
	binVer := filepath.Join(paths.BinDir(), "v9.9.9", "host")
	large := strings.Repeat("x", maxSystemdUnitBytes+1024) + " " + binVer + "\n"
	if err := os.WriteFile(filepath.Join(uDir, "huge.service"), []byte(large), 0o600); err != nil {
		t.Fatal(err)
	}
	used := helpersInUse()
	if used["v9.9.9"] {
		t.Fatal("helpersInUse read past maxSystemdUnitBytes cap")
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
