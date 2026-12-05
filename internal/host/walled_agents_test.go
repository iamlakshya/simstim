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

func TestMapJoinedAgentArgvMicroVMChecksAgentsDisk(t *testing.T) {
	useTempHostDirs(t)

	primary := &Manifest{
		ID:   NewID(),
		Name: "vm-box",
		Wall: &WallRecord{Level: api.LevelMicroVM, Driver: "chv"},
	}

	// 1. No agents disk recorded on primary -> agent_not_in_sandbox.
	if _, _, _, _, _, _, _, err := mapJoinedAgentArgv(primary, NewArgs{Agent: "claude"}); err == nil {
		t.Fatal("expected agent_not_in_sandbox when primary.Agents is empty")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "agent_not_in_sandbox" {
			t.Fatalf("empty primary.Agents err = %#v, want agent_not_in_sandbox", err)
		}
	}

	// 2. Digest recorded but disk image file missing -> agent_not_in_sandbox.
	hexDigest := strings.Repeat("d", 64)
	primary.Agents = "sha256:" + hexDigest
	if _, _, _, _, _, _, _, err := mapJoinedAgentArgv(primary, NewArgs{Agent: "claude"}); err == nil {
		t.Fatal("expected agent_not_in_sandbox when agents disk file is missing")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "agent_not_in_sandbox" {
			t.Fatalf("missing disk err = %#v, want agent_not_in_sandbox", err)
		}
	}

	// 3. Agents disk exists and latest.json lists only "claude": claude succeeds, codex is refused.
	agentsDir := ImageStore().AgentsDir()
	if err := os.MkdirAll(agentsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	diskPath := filepath.Join(agentsDir, hexDigest+".erofs")
	if err := os.WriteFile(diskPath, []byte("fake-agents-disk"), 0o444); err != nil {
		t.Fatal(err)
	}
	rec := api.AgentsDiskRecord{
		Digest: primary.Agents,
		Path:   diskPath,
		Format: "erofs",
		Size:   16,
		Agents: []string{"claude"},
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentsDir, "latest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	argv, _, _, _, _, _, _, err := mapJoinedAgentArgv(primary, NewArgs{Agent: "claude"})
	if err != nil || len(argv) == 0 || argv[0] != "/opt/agents/bin/claude" {
		t.Fatalf("mapJoinedAgentArgv(claude) = (%v, %v), want /opt/agents/bin/claude", argv, err)
	}
	if _, _, _, _, _, _, _, err := mapJoinedAgentArgv(primary, NewArgs{Agent: "codex"}); err == nil {
		t.Fatal("expected agent_not_in_sandbox for codex absent from agents disk record")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "agent_not_in_sandbox" {
			t.Fatalf("absent codex err = %#v, want agent_not_in_sandbox", err)
		}
	}

	// 4. Shell join uses agent-table metadata (IsShell) without needing an agents disk entry.
	shArgv, shKind, _, _, _, _, _, err := mapJoinedAgentArgv(primary, NewArgs{Agent: "shell"})
	if err != nil || shKind != "shell" || len(shArgv) != 1 || shArgv[0] != "/bin/sh" {
		t.Fatalf("mapJoinedAgentArgv(shell) = (%v, %q, %v), want ([/bin/sh], shell, nil)", shArgv, shKind, err)
	}

	// 5. Process/gVisor shell join propagates missing/mismatched rootfs errors instead
	// of falling back to inspecting the host's /bin/bash, while plain wall uses host shell.
	missingProc := &Manifest{
		ID:    "proc2345",
		Image: &ManifestImage{Ref: "example.test/missing:v1", Digest: "sha256:" + strings.Repeat("1", 64)},
		Wall:  &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if got, _, _, _, _, _, _, err := mapJoinedAgentArgv(missingProc, NewArgs{Agent: "shell"}); err == nil {
		t.Fatalf("mapJoinedAgentArgv(process, missing rootfs) = %v, nil; want rootfs error", got)
	}
	plainPrimary := &Manifest{
		ID:   "plai2345",
		Wall: &WallRecord{Level: api.LevelNone, Driver: "plain"},
	}
	if got, _, _, _, _, _, _, err := mapJoinedAgentArgv(plainPrimary, NewArgs{Agent: "shell"}); err != nil || len(got) != 1 || got[0] == "" {
		t.Fatalf("mapJoinedAgentArgv(plain, shell) = (%v, %v), want host shell", got, err)
	}
}
