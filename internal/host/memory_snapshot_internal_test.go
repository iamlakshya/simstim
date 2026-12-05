package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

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
