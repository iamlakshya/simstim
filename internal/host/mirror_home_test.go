package host

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

// TestSaveMirrorHomeFilesAtomicAndRefreshMirrorRefusesAlive verifies Agy #10,
// Codex #11, and Codex #12.
func TestSaveMirrorHomeFilesAtomicAndRefreshMirrorRefusesAlive(t *testing.T) {
	home := testhome.TempDir(t, "mirh-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	const id = "mirh2345"
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   "mirror-safe",
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	// 1. Save valid TOML settings, then attempt an update with broken TOML:
	// prior valid settings must remain intact on disk.
	if _, err := saveMirrorHomeFiles(id, []api.HomeFile{
		{RelPath: ".codex/config.toml", Data: []byte("model = \"o3\"\n")},
	}, nil); err != nil {
		t.Fatalf("initial saveMirrorHomeFiles: %v", err)
	}
	if _, err := saveMirrorHomeFiles(id, []api.HomeFile{
		{RelPath: ".codex/config.toml", Data: []byte("[broken toml")},
	}, nil); err == nil {
		t.Fatal("expected malformed TOML to fail saveMirrorHomeFiles")
	}
	loaded, err := LoadMirrorHomeFiles(id)
	if err != nil || len(loaded) != 1 || !strings.Contains(string(loaded[0].Data), `model = "o3"`) {
		t.Fatalf("existing mirrored settings damaged after rejected update: %+v (%v)", loaded, err)
	}

	// 2. RefreshMirror refuses while session socket is alive (Codex #11).
	sock := paths.Socket(id)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	err = RefreshMirror(api.MirrorRefreshArgs{
		ID:          id,
		GitUserName: "Should Not Apply",
	})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "agent_running" {
		t.Fatalf("RefreshMirror while alive = %v, want agent_running", err)
	}
}

func TestLoadMirrorHomeFilesEnforcesWalkEntryCapAndEarlyStopsAtMaxFiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	// 1. Entry cap stops wide empty-directory trees.
	oldMax := maxMirrorWalkEntries
	t.Cleanup(func() { maxMirrorWalkEntries = oldMax })
	maxMirrorWalkEntries = 10

	id := "mcap2345"
	mhDir := mirrorHomeDir(id)
	for i := range 15 {
		if err := os.MkdirAll(filepath.Join(mhDir, fmt.Sprintf("d%02d", i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := LoadMirrorHomeFiles(id); err == nil || !strings.Contains(err.Error(), "maximum entry count") {
		t.Fatalf("LoadMirrorHomeFiles over entry cap = %v, want maximum entry count error", err)
	}

	// 2. Early exit stops once api.MaxMirrorHomeFiles regular files are collected.
	maxMirrorWalkEntries = 10_000
	id2 := "mful2345"
	mhDir2 := mirrorHomeDir(id2)
	if err := os.MkdirAll(filepath.Join(mhDir2, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range api.MaxMirrorHomeFiles + 10 {
		p := filepath.Join(mhDir2, ".claude", fmt.Sprintf("f%04d.json", i))
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := LoadMirrorHomeFiles(id2)
	if err != nil {
		t.Fatalf("LoadMirrorHomeFiles at cap: %v", err)
	}
	if len(files) != api.MaxMirrorHomeFiles {
		t.Fatalf("LoadMirrorHomeFiles len = %d, want %d", len(files), api.MaxMirrorHomeFiles)
	}
	_ = paths.SessionDir(id)
}
