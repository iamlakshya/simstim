package host

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestForkRewritesSeededWorkspaceAndMounts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	parentID := "seed2345"
	childID := "seed6723"
	repo1Host := filepath.Join(paths.WorkDir(parentID), "api")
	repo2Host := filepath.Join(paths.WorkDir(parentID), "web")
	if err := paths.EnsurePrivateDir(repo1Host); err != nil {
		t.Fatal(err)
	}
	if err := paths.EnsurePrivateDir(repo2Host); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo1Host, "a.txt"), []byte("r1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo2Host, "b.txt"), []byte("r2"), 0o600); err != nil {
		t.Fatal(err)
	}

	parent := &Manifest{
		Schema: 1, ID: parentID, Name: "multi-seed", Cwd: "/work/api",
		SeedRepos: []api.SeedRepoRecord{
			{Name: "api", Dir: repo1Host, Branch: brand.Name + "/" + parentID + "/work", SeedHead: "1111111111111111111111111111111111111111"},
			{Name: "web", Dir: repo2Host, Branch: brand.Name + "/" + parentID + "/work", SeedHead: "2222222222222222222222222222222222222222"},
		},
		Wall: &WallRecord{
			Level:          api.LevelProcess,
			Driver:         "process",
			WorkspaceHost:  repo1Host,
			WorkspaceGuest: "/work/api",
			ExtraRW:        []WallMount{{Source: repo2Host, Dest: "/work/web"}},
			ExtraRO:        []WallMount{{Source: "/opt/agents/bin/claude", Dest: "/opt/agents/bin/claude", ReadOnly: true}},
		},
	}

	if err := CopyForkSessionData(parent, childID, nil); err != nil {
		t.Fatalf("CopyForkSessionData: %v", err)
	}
	child, err := cloneManifestForFork(parent, childID, "multi-seed-fork", []string{"/bin/sh"}, "test", time.Now().UTC())
	if err != nil {
		t.Fatalf("cloneManifestForFork: %v", err)
	}

	wantRepo1 := filepath.Join(paths.WorkDir(childID), "api")
	wantRepo2 := filepath.Join(paths.WorkDir(childID), "web")
	if child.Wall.WorkspaceHost != wantRepo1 {
		t.Fatalf("child WorkspaceHost = %q, want %q", child.Wall.WorkspaceHost, wantRepo1)
	}
	if child.SeedRepos[0].Dir != wantRepo1 || child.SeedRepos[0].Branch != brand.Name+"/"+childID+"/work" {
		t.Fatalf("child SeedRepos[0] = %+v", child.SeedRepos[0])
	}
	if child.SeedRepos[1].Dir != wantRepo2 || child.Wall.ExtraRW[0].Source != wantRepo2 {
		t.Fatalf("child repo2 = %+v mount=%+v", child.SeedRepos[1], child.Wall.ExtraRW[0])
	}
	if child.Wall.ExtraRO[0].Source != "/opt/agents/bin/claude" {
		t.Fatalf("external ExtraRO mount should stay unchanged: %+v", child.Wall.ExtraRO[0])
	}
	gdir1, head1, err := ResolvePullGuestRepo(child, "api")
	if err != nil || gdir1 != "/work/api" || head1 != parent.SeedRepos[0].SeedHead {
		t.Fatalf("ResolvePullGuestRepo(api) = (%q, %q, %v)", gdir1, head1, err)
	}
	gdir2, head2, err := ResolvePullGuestRepo(child, "web")
	if err != nil || gdir2 != "/work/web" || head2 != parent.SeedRepos[1].SeedHead {
		t.Fatalf("ResolvePullGuestRepo(web) = (%q, %q, %v)", gdir2, head2, err)
	}
	if b, err := os.ReadFile(filepath.Join(wantRepo1, "a.txt")); err != nil || string(b) != "r1" {
		t.Fatalf("copied repo1/a.txt = %q err=%v", string(b), err)
	}
	if b, err := os.ReadFile(filepath.Join(wantRepo2, "b.txt")); err != nil || string(b) != "r2" {
		t.Fatalf("copied repo2/b.txt = %q err=%v", string(b), err)
	}
}

func TestForkClonesPolicyLayersExcludesOnceAndExpired(t *testing.T) {
	now := time.Now().UTC()
	future := now.Add(30 * time.Minute)
	past := now.Add(-5 * time.Minute)

	parent := &Manifest{
		Schema:       1,
		ID:           "lay23456",
		Name:         "layered-parent",
		Cwd:          "/work",
		RepoSections: []string{"github.com/org/app"},
		Agent:        AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Wall: &WallRecord{
			Level:          api.LevelProcess,
			Driver:         "process",
			WorkspaceHost:  "/tmp/parent",
			WorkspaceGuest: "/work",
			Profile:        "strict",
		},
		Layers: []api.Layer{
			{
				Kind: api.LayerAll,
				Lock: &api.Lock{Deny: []string{"locked.evil.example"}},
			},
			{
				Kind:    api.LayerProfile,
				Name:    "strict",
				Sandbox: &api.LayerSandbox{Preset: "locked"},
				Network: &api.LayerNetwork{Allow: []string{"profile.allowed.example"}},
			},
			{
				Kind: api.LayerSession,
				Rules: []api.Rule{
					{ID: "g111111", Action: "allow", Door: "net", Target: "persist.session.example", Layer: api.LayerSession},
					{ID: "g222222", Action: "allow", Door: "net", Target: "future.timed.example", Layer: api.LayerSession, ExpiresAt: &future},
					{ID: "g333333", Action: "allow", Door: "net", Target: "expired.timed.example", Layer: api.LayerSession, ExpiresAt: &past},
					{ID: "g444444", Action: "allow", Door: "net", Target: "once.only.example", Layer: api.LayerSession, Once: true},
				},
			},
		},
	}

	child, err := cloneManifestForFork(parent, "lay67234", "layered-fork", []string{"/bin/sh"}, "test", now)
	if err != nil {
		t.Fatalf("cloneManifestForFork: %v", err)
	}
	if !slices.Equal(child.RepoSections, parent.RepoSections) {
		t.Fatalf("RepoSections = %v, want %v", child.RepoSections, parent.RepoSections)
	}
	if len(child.Layers) != 3 || child.Policy == nil {
		t.Fatalf("child Layers=%d Policy=%v, want 3 layers and merged Policy", len(child.Layers), child.Policy)
	}
	// Merge a live egress hold-approved session grant alongside a live --once grant.
	merged, err := MergeLiveSessionRulesIntoLayers(child.Layers, []api.PolicyRule{
		{Action: "allow", Door: "net", Target: "live.hold.example", Layer: "session"},
		{Action: "allow", Door: "net", Target: "live.once.example", Layer: "session", Once: 1},
	}, now)
	if err != nil {
		t.Fatalf("MergeLiveSessionRulesIntoLayers: %v", err)
	}
	if err := ApplyForkPolicyLayers(child, merged); err != nil {
		t.Fatalf("ApplyForkPolicyLayers: %v", err)
	}

	tomlDoc, err := RebuildPolicyTOML(child)
	if err != nil {
		t.Fatalf("RebuildPolicyTOML(child): %v", err)
	}
	for _, want := range []string{"locked.evil.example", "profile.allowed.example", "persist.session.example", "live.hold.example"} {
		if !strings.Contains(tomlDoc, want) {
			t.Errorf("rebuilt child PolicyTOML missing %q:\n%s", want, tomlDoc)
		}
	}
	for _, forbid := range []string{"expired.timed.example", "once.only.example", "live.once.example"} {
		if strings.Contains(tomlDoc, forbid) {
			t.Errorf("rebuilt child PolicyTOML must exclude %q:\n%s", forbid, tomlDoc)
		}
	}
	// Active timed grant stays in the session layer for replayTimedSessionGrants.
	foundTimed := false
	for _, l := range child.Layers {
		if l.Kind != api.LayerSession {
			continue
		}
		for _, r := range l.Rules {
			if r.Target == "future.timed.example" && r.ExpiresAt != nil {
				foundTimed = true
			}
			if r.Target == "expired.timed.example" || r.Target == "once.only.example" || r.Target == "live.once.example" {
				t.Errorf("child session layer retained forbidden rule %+v", r)
			}
		}
	}
	if !foundTimed {
		t.Fatalf("child session layer lost active timed grant future.timed.example: %+v", child.Layers)
	}
}

func TestMergeLiveSessionRulesPropagatesErrorsAndDeduplicatesCanonicalFields(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	future := now.Add(time.Hour)

	base := []api.Layer{
		{
			Kind:    api.LayerProfile,
			Name:    "strict",
			Sandbox: &api.LayerSandbox{Preset: "locked"},
		},
		{
			Kind: api.LayerSession,
			Rules: []api.Rule{
				{
					Action:    "allow",
					Door:      string(api.DoorNet),
					Target:    "timed.example",
					Mode:      "for=1h",
					Layer:     api.LayerSession,
					ExpiresAt: &future,
				},
				{
					Action: "allow",
					Door:   string(api.DoorNet),
					Target: "api.anthropic.com",
					Mode:   "custom-mode",
					Layer:  api.LayerSession,
					Tools:  []string{"web_search", "code_execution"},
				},
			},
		},
	}

	// 1. Live rules matching existing timed or tool-scoped rules (with different
	// Mode strings and different tool order) must deduplicate rather than duplicate.
	futureSame := future.In(time.FixedZone("UTC+2", 2*3600))
	merged, err := MergeLiveSessionRulesIntoLayers(base, []api.PolicyRule{
		{Action: "allow", Door: "net", Target: "TIMED.EXAMPLE", Layer: "session", ExpiresAt: &futureSame},
		{Action: "allow", Door: "net", Target: "api.anthropic.com", Layer: "session", Tools: []string{"code_execution", "web_search"}},
	}, now)
	if err != nil {
		t.Fatalf("MergeLiveSessionRulesIntoLayers(dedup): %v", err)
	}
	var sessRules []api.Rule
	for _, l := range merged {
		if l.Kind == api.LayerSession {
			sessRules = l.Rules
		}
	}
	if len(sessRules) != 2 {
		t.Fatalf("session rules = %d (%+v), want 2 without duplicates", len(sessRules), sessRules)
	}

	// 2. Malformed live rule must propagate a merge error instead of silently dropping live grants.
	if _, err := MergeLiveSessionRulesIntoLayers(base, []api.PolicyRule{
		{Action: "deny", Door: "net", Target: "bad host with spaces", Layer: "session"},
	}, now); err == nil {
		t.Fatal("MergeLiveSessionRulesIntoLayers accepted invalid live rule without returning error")
	}
}
