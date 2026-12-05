package supervisor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestResolveMicroVMAgentsDiskIgnoresLegacyLatest(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	agentsDir := host.ImageStore().AgentsDir()
	if err := os.MkdirAll(agentsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyHex := strings.Repeat("d", 64)
	legacyPath := filepath.Join(agentsDir, legacyHex+".img")
	if err := os.WriteFile(legacyPath, []byte("legacy-host-agents-disk"), 0o444); err != nil {
		t.Fatal(err)
	}
	rec := api.AgentsDiskRecord{
		Digest: "sha256:" + legacyHex,
		Path:   legacyPath,
		Format: "ext4",
		Size:   23,
		Agents: []string{"claude"},
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentsDir, "latest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Empty m.Agents must never fall back to LatestAgentsDisk().
	if got, err := resolveMicroVMAgentsDisk(&host.Manifest{ID: "vm000001"}); err != nil || got != "" {
		t.Fatalf("resolveMicroVMAgentsDisk(empty m.Agents) = (%q, %v), want empty nil", got, err)
	}

	// Explicitly recorded m.Agents still resolves by digest.
	if got, err := resolveMicroVMAgentsDisk(&host.Manifest{ID: "vm000002", Agents: "sha256:" + legacyHex}); err != nil || got != legacyPath {
		t.Fatalf("resolveMicroVMAgentsDisk(recorded digest) = (%q, %v), want (%q, nil)", got, err, legacyPath)
	}

	// Missing pinned agents digest must return an error instead of silently returning "".
	missingHex := strings.Repeat("e", 64)
	if got, err := resolveMicroVMAgentsDisk(&host.Manifest{ID: "vm000003", Agents: "sha256:" + missingHex}); err == nil || got != "" {
		t.Fatalf("resolveMicroVMAgentsDisk(missing pinned digest) = (%q, %v), want error", got, err)
	}

	// Snapshot metadata for unset/zero manifest limits and runtime uses resolved defaults
	// matching host.ValidateMemorySnapshot expectations.
	mZero := &host.Manifest{ID: "vm234567", Wall: &host.WallRecord{Driver: "chv"}}
	csb := &chvSandbox{runtimeLabel: "2026.11.0", cpus: 2, memoryBytes: 1 << 30, toolsRootHash: "thash", imageRootHash: "ihash"}
	meta := csb.SnapshotMeta(mZero)
	if meta.Runtime != "2026.11.0" || meta.CPUs != 2 || meta.MemoryBytes != 1<<30 {
		t.Fatalf("chvSandbox.SnapshotMeta(zero manifest) = %+v, want runtime=2026.11.0 cpus=2 mem=1GiB", meta)
	}
	stageDir := filepath.Join(paths.SessionDir("vm234567"), "snap-stage")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"config.json", "state.json", "memory-ranges"} {
		if err := os.WriteFile(filepath.Join(stageDir, name), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := host.InstallMemorySnapshot("vm234567", stageDir, meta); err != nil {
		t.Fatalf("InstallMemorySnapshot: %v", err)
	}
	if _, reason, ok := host.ValidateMemorySnapshot("vm234567", host.MemorySnapshotExpect{
		Driver:        "chv",
		Runtime:       "2026.11.0",
		ToolsRootHash: "thash",
		ImageRootHash: "ihash",
		CPUs:          2,
		MemoryBytes:   1 << 30,
		VsockSocket:   meta.VsockSocket,
	}); !ok {
		t.Fatalf("ValidateMemorySnapshot rejected resolved defaults: %s", reason)
	}
	sup := &Supervisor{id: "vm234567"}
	fbMeta := sup.buildMemorySnapshotMeta(mZero)
	if fbMeta.CPUs != 2 || fbMeta.MemoryBytes != 1<<30 {
		t.Fatalf("buildMemorySnapshotMeta(zero manifest) = %+v, want cpus=2 mem=1GiB", fbMeta)
	}
}
