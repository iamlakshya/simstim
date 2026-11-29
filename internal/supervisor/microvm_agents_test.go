package supervisor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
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
	if got := resolveMicroVMAgentsDisk(&host.Manifest{ID: "vm000001"}); got != "" {
		t.Fatalf("resolveMicroVMAgentsDisk(empty m.Agents) = %q, want empty", got)
	}

	// Explicitly recorded m.Agents still resolves by digest.
	if got := resolveMicroVMAgentsDisk(&host.Manifest{ID: "vm000002", Agents: "sha256:" + legacyHex}); got != legacyPath {
		t.Fatalf("resolveMicroVMAgentsDisk(recorded digest) = %q, want %q", got, legacyPath)
	}
}
