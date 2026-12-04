package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestAttachAgentsDiskUsesPinnedArtefactCacheAndIgnoresHostHome(t *testing.T) {
	home := setupArtefactTestEnv(t)

	// Plant host-home installs under ~/.local/bin and ~/.local/share/claude;
	// walled agents disks must NEVER read them (decision 0061).
	localBin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(localBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localBin, "claude"), []byte("#!/bin/sh\necho HOST-CLAUDE\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", localBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	origEnsure := ensurePinnedAgent
	origCached := cachedPinnedAgents
	t.Cleanup(func() {
		ensurePinnedAgent = origEnsure
		cachedPinnedAgents = origCached
	})

	// With zero pinned agents cached (even though ~/.local/bin/claude exists),
	// EnsureAgentsDisk fails closed with no_agents rather than reading ~/.local.
	cachedPinnedAgents = func(string) []PinnedAgent { return nil }
	_, _, err := EnsureAgentsDisk(context.Background())
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "no_agents" {
		t.Fatalf("EnsureAgentsDisk with empty cache = %#v, want no_agents", err)
	}

	// Populate verified pinned binaries in the content-addressed artefact cache.
	if err := ensureArtefactDirs(); err != nil {
		t.Fatal(err)
	}
	claudeV1 := paths.ArtefactFile(strings.Repeat("1", 64))
	codexV1 := filepath.Join(paths.ArtefactAgentDir("codex", strings.Repeat("2", 64)), "codex")
	if err := os.MkdirAll(filepath.Dir(codexV1), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(claudeV1, []byte("#!/bin/sh\necho pinned-claude-v1\n"), 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(codexV1, []byte("#!/bin/sh\necho pinned-codex-v1\n"), 0o555); err != nil {
		t.Fatal(err)
	}

	pinned := []PinnedAgent{
		{Kind: "claude", Version: "2.1.326", Format: agents.ReleaseBinary, BinaryName: "claude", SHA256: strings.Repeat("1", 64), BinaryPath: claudeV1},
		{Kind: "codex", Version: "0.172.0", Format: agents.ReleaseTarGz, BinaryName: "codex", SHA256: strings.Repeat("2", 64), BinaryPath: codexV1},
	}
	cachedPinnedAgents = func(string) []PinnedAgent { return pinned }
	ensurePinnedAgent = func(_ context.Context, ag agents.Agent, _ string) (PinnedAgent, error) {
		for _, pa := range pinned {
			if pa.Kind == ag.Kind {
				return pa, nil
			}
		}
		return PinnedAgent{}, UserError("agent_unpinned", ag.Kind+" unpinned", "pin it")
	}

	ctx := context.Background()
	m1 := &Manifest{Schema: 1, ID: "sess2345", Name: "vm1", Agent: AgentInfo{Kind: "claude"}}
	if err := paths.EnsurePrivateDir(paths.SessionDir(m1.ID)); err != nil {
		t.Fatal(err)
	}
	disk1Path, err := AttachAgentsDisk(ctx, m1)
	if err != nil {
		t.Fatalf("AttachAgentsDisk 1: %v", err)
	}
	if m1.Agents == "" || !strings.HasPrefix(m1.Agents, "sha256:") {
		t.Fatalf("m1.Agents = %q, want sha256 digest", m1.Agents)
	}
	if err := m1.Save(); err != nil {
		t.Fatal(err)
	}
	disk1Digest := m1.Agents

	// Doctor check reports the built agents disk with claude and codex.
	checks := AgentsDiskCheck()
	if len(checks) != 1 || !checks[0].OK || checks[0].Name != "agents disk" || !strings.Contains(checks[0].Detail, "claude") || !strings.Contains(checks[0].Detail, "codex") {
		t.Fatalf("AgentsDiskCheck() = %+v", checks)
	}

	// Rebuilding without changes reuses disk1.
	recReuse, rebuilt, err := EnsureAgentsDisk(ctx)
	if err != nil || rebuilt || recReuse.Digest != disk1Digest {
		t.Fatalf("EnsureAgentsDisk reuse = (%+v, rebuilt=%v, err=%v), want reuse of %s", recReuse, rebuilt, err, disk1Digest)
	}

	// Updating a pinned agent release produces a new digest; PruneImages keeps
	// disk1 while m1 still references it, then prunes disk1 once m1 moves on.
	claudeV2 := paths.ArtefactFile(strings.Repeat("3", 64))
	if err := os.WriteFile(claudeV2, []byte("#!/bin/sh\necho pinned-claude-v2\n"), 0o555); err != nil {
		t.Fatal(err)
	}
	pinned[0].SHA256 = strings.Repeat("3", 64)
	pinned[0].BinaryPath = claudeV2

	rec2, err := BuildAgentsDisk(ctx)
	if err != nil {
		t.Fatalf("BuildAgentsDisk v2: %v", err)
	}
	if rec2.Digest == disk1Digest {
		t.Fatalf("BuildAgentsDisk after pinned update kept old digest %s", disk1Digest)
	}

	if _, err := PruneImages(); err != nil {
		t.Fatalf("PruneImages while session references disk1: %v", err)
	}
	if got, err := AgentsDiskPath(disk1Digest); err != nil || got != disk1Path {
		t.Fatalf("AgentsDiskPath(disk1) = (%q, %v), want %q", got, err, disk1Path)
	}

	disk2Path, err := AttachAgentsDisk(ctx, m1)
	if err != nil {
		t.Fatalf("AttachAgentsDisk next start: %v", err)
	}
	if m1.Agents != rec2.Digest || disk2Path != rec2.Path {
		t.Fatalf("m1 next start = (%s, %s), want (%s, %s)", m1.Agents, disk2Path, rec2.Digest, rec2.Path)
	}
	if err := m1.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := PruneImages(); err != nil {
		t.Fatalf("PruneImages after session moved to disk2: %v", err)
	}
	if _, err := os.Stat(disk1Path); !os.IsNotExist(err) {
		t.Fatalf("expected unreferenced old agents disk %s to be pruned, stat err=%v", disk1Path, err)
	}
	if _, err := os.Stat(disk2Path); err != nil {
		t.Fatalf("expected latest agents disk %s to remain, err=%v", disk2Path, err)
	}
}

func TestWalledEnvDisablesAgentSelfUpdaters(t *testing.T) {
	claude, ok := agents.Find("claude")
	if !ok {
		t.Fatal("claude not in agent table")
	}
	env, _ := processWalledEnv(NewArgs{}, "sess1", "", nil, claude, false)
	if !slices.Contains(env, "DISABLE_AUTOUPDATER=1") {
		t.Errorf("claude processWalledEnv missing DISABLE_AUTOUPDATER=1: %v", env)
	}
	plainEnv, _ := walledEnv(NewArgs{}, "sess1", "/home/agent", "/usr/bin/claude", claude, false)
	if !slices.Contains(plainEnv, "DISABLE_AUTOUPDATER=1") {
		t.Errorf("claude walledEnv missing DISABLE_AUTOUPDATER=1: %v", plainEnv)
	}

	codex, ok := agents.Find("codex")
	if !ok {
		t.Fatal("codex not in agent table")
	}
	cenv, _ := processWalledEnv(NewArgs{}, "sess2", "", nil, codex, false)
	if !slices.Contains(cenv, "NO_UPDATE_NOTIFIER=1") {
		t.Errorf("codex processWalledEnv missing NO_UPDATE_NOTIFIER=1: %v", cenv)
	}
}
