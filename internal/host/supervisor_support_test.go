package host

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestMemTrackerStepMatchesHolderOnOOMKillTick(t *testing.T) {
	var tr MemTracker
	const limit = 1 << 30 // 1 GiB

	// First tick: above memAlone (96%) starts a warning episode.
	res1 := tr.Step(MemSample{
		Limit:  limit,
		Pinned: limit * 96 / 100,
	}, false, time.Time{})
	if !res1.Warned || !res1.Mark {
		t.Fatalf("tick 1 = %+v, want Warned=true Mark=true", res1)
	}
	origUsage := res1.Usage

	// Attach while warning is not yet shown, then trigger an OOM kill tick
	// with lower pinned memory (50%): like Holder.checkMemory, an OOM kill tick
	// must NOT mutate shown, attach, mark, or usage.
	tr.NoteAttach(false)
	res2 := tr.Step(MemSample{
		Limit:  limit,
		Pinned: limit / 2,
		Kills:  1,
	}, true, time.Now().Add(time.Second))
	if res2.ChildOOM {
		t.Fatalf("tick 2 claimed ChildOOM immediately, want delayed claim on next tick: %+v", res2)
	}
	if !tr.w.shown.IsZero() || !tr.w.attach.IsZero() {
		t.Fatalf("OOM kill tick mutated shown=%v or attach=%v", tr.w.shown, tr.w.attach)
	}
	if res2.Usage != origUsage {
		t.Fatalf("OOM kill tick overwrote usage = %q, want %q", res2.Usage, origUsage)
	}
	if !res2.Mark {
		t.Fatalf("OOM kill tick cleared mark prematurely: %+v", res2)
	}

	// Next tick claims the noted child OOM kill and clears the warning mark.
	res3 := tr.Step(MemSample{
		Limit:  limit,
		Pinned: limit / 2,
		Kills:  1,
	}, true, time.Time{})
	if !res3.ChildOOM || res3.Mark {
		t.Fatalf("tick 3 = %+v, want ChildOOM=true Mark=false", res3)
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
}

func TestDefaultChildNameUsesAgentTableMetadata(t *testing.T) {
	useTempHostDirs(t)
	primID := NewID()
	if got, err := defaultChildName("app", primID, "shell"); err != nil || got != "app-sh" {
		t.Errorf("defaultChildName(shell) = %q (%v), want app-sh", got, err)
	}
	if got, err := defaultChildName("app", primID, "claude"); err != nil || got != "app-claude" {
		t.Errorf("defaultChildName(claude) = %q (%v), want app-claude", got, err)
	}
	if got, err := defaultChildName("app", primID, ""); err != nil || got != "app-run" {
		t.Errorf("defaultChildName(empty) = %q (%v), want app-run", got, err)
	}
}
