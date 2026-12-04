package host

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestCheckMicroVMJoinedAgentUsesPerDigestRecordAndFailsClosed(t *testing.T) {
	useTempHostDirs(t)

	agentsDir := ImageStore().AgentsDir()
	if err := os.MkdirAll(agentsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	oldHex := strings.Repeat("a", 64)
	newHex := strings.Repeat("b", 64)
	oldDisk := filepath.Join(agentsDir, oldHex+".erofs")
	newDisk := filepath.Join(agentsDir, newHex+".erofs")
	if err := os.WriteFile(oldDisk, []byte("old-disk"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newDisk, []byte("new-disk"), 0o444); err != nil {
		t.Fatal(err)
	}

	writeRec := func(name string, rec api.AgentsDiskRecord) {
		t.Helper()
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(agentsDir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Write newer latest.json listing both claude and codex, while primary's
	// mounted oldHex disk only contains claude in its per-digest sidecar.
	writeRec("latest.json", api.AgentsDiskRecord{
		Digest: "sha256:" + newHex,
		Path:   newDisk,
		Format: "erofs",
		Agents: []string{"claude", "codex"},
	})
	writeRec(oldHex+".json", api.AgentsDiskRecord{
		Digest: "sha256:" + oldHex,
		Path:   oldDisk,
		Format: "erofs",
		Agents: []string{"claude"},
	})

	primary := &Manifest{
		ID:     NewID(),
		Name:   "vm-old",
		Agents: "sha256:" + oldHex,
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv"},
	}

	if argv, _, _, _, _, _, _, err := mapJoinedAgentArgv(primary, NewArgs{Agent: "claude"}); err != nil || len(argv) == 0 || argv[0] != "/opt/agents/bin/claude" {
		t.Fatalf("mapJoinedAgentArgv(claude on non-latest disk) = (%v, %v), want /opt/agents/bin/claude", argv, err)
	}
	var pe *proto.Error
	if _, _, _, _, _, _, _, err := mapJoinedAgentArgv(primary, NewArgs{Agent: "codex"}); !errors.As(err, &pe) || pe.Code != "agent_not_in_sandbox" {
		t.Fatalf("mapJoinedAgentArgv(codex absent from non-latest disk) = %#v, want agent_not_in_sandbox", err)
	}

	// Empty agent list in per-digest sidecar must fail closed.
	writeRec(oldHex+".json", api.AgentsDiskRecord{
		Digest: "sha256:" + oldHex,
		Path:   oldDisk,
		Format: "erofs",
		Agents: nil,
	})
	if _, _, _, _, _, _, _, err := mapJoinedAgentArgv(primary, NewArgs{Agent: "claude"}); !errors.As(err, &pe) || pe.Code != "agent_not_in_sandbox" {
		t.Fatalf("mapJoinedAgentArgv(empty agents list) = %#v, want agent_not_in_sandbox", err)
	}

	// Missing sidecar when latest.json points to a different digest must fail closed.
	if err := os.Remove(filepath.Join(agentsDir, oldHex+".json")); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, _, _, err := mapJoinedAgentArgv(primary, NewArgs{Agent: "claude"}); !errors.As(err, &pe) || pe.Code != "agent_not_in_sandbox" {
		t.Fatalf("mapJoinedAgentArgv(missing sidecar for non-latest disk) = %#v, want agent_not_in_sandbox", err)
	}
}
