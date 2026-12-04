package client

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestBuildPlaceRequestAndEvaluatePlaceDryRun(t *testing.T) {
	const gib = int64(1 << 30)
	st := NewStore(Roots{
		ConfigDir: t.TempDir(),
		CacheDir:  t.TempDir(),
		StateDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
	})
	settings := DefaultSettings()
	req, err := BuildPlaceRequest(PlaceRequestOptions{
		Settings:  settings,
		WallFlag:  api.LevelGVisor,
		Agent:     "claude",
		Memory:    4 * gib,
		HasMemory: true,
		CPUs:      2,
		HasCPUs:   true,
	})
	if err != nil {
		t.Fatalf("BuildPlaceRequest: %v", err)
	}
	if req.Need.Memory != 4*gib || req.Need.CPUs != 2 || req.Need.MinLevel != api.LevelGVisor || !req.MemoryPinned || !req.CPUsPinned {
		t.Fatalf("req = %+v", req)
	}

	box := Host{Name: "box", WallFloor: api.LevelGVisor, SSH: "dev@box"}
	res := EvaluatePlaceDryRun(context.Background(), st, []Host{box}, req, func(_ context.Context, _ []Host, _ time.Duration) map[string]FactsResult {
		return map[string]FactsResult{
			"box": {
				Host: box, Awake: true, RTT: 5 * time.Millisecond,
				Facts: &api.HostFacts{Arch: "amd64", Level: api.LevelGVisor, Room: 8 * gib, DiskFree: 40 * gib},
			},
		}
	})
	if len(res.Ranked) != 1 || res.Ranked[0].Host.Name != "box" {
		t.Fatalf("EvaluatePlaceDryRun ranked = %+v, rejected = %+v", res.Ranked, res.Rejected)
	}
}

func TestBuildLocalPolicySnapshotUsesInjectedStore(t *testing.T) {
	cfgDir := t.TempDir()
	st := NewStore(Roots{
		ConfigDir: cfgDir,
		CacheDir:  t.TempDir(),
		StateDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
	})
	cfg := "[sandbox]\npreset = \"balanced\"\n[profiles.untrusted.network]\ndeny = [\"evil.example\"]\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveHost(context.Background(), Host{Name: "box", SSH: "dev@box", WallFloor: api.LevelGVisor}); err != nil {
		t.Fatal(err)
	}
	snap, err := BuildLocalPolicySnapshot(context.Background(), st, "box", "", "untrusted", time.Now())
	if err != nil {
		t.Fatalf("BuildLocalPolicySnapshot: %v", err)
	}
	if snap.Profile != "untrusted" || snap.Level != api.LevelGVisor {
		t.Fatalf("snap = profile:%q level:%q", snap.Profile, snap.Level)
	}
	foundDeny := false
	for _, r := range snap.Rules {
		if r.Action == "deny" && r.Target == "evil.example" {
			foundDeny = true
		}
	}
	if !foundDeny {
		t.Fatalf("snap.Rules missing evil.example deny: %+v", snap.Rules)
	}
}

func TestBuildLocalPolicySnapshotUsesMergedModelTools(t *testing.T) {
	cfgDir := t.TempDir()
	st := NewStore(Roots{
		ConfigDir: cfgDir,
		CacheDir:  t.TempDir(),
		StateDir:  t.TempDir(),
		HomeDir:   t.TempDir(),
	})
	cfg := `
[network.model_tools]
"api.anthropic.com" = ["web_search", "web_fetch"]
"api.openai.com" = ["web_search"]

[profiles.strict.network.model_tools]
"api.anthropic.com" = ["!web_search", "code_execution"]
"api.openai.com" = ["!web_search"]
`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := BuildLocalPolicySnapshot(context.Background(), st, "", "", "strict", time.Now())
	if err != nil {
		t.Fatalf("BuildLocalPolicySnapshot: %v", err)
	}
	var toolRules []api.PolicyRule
	for _, r := range snap.Rules {
		if len(r.Tools) > 0 {
			toolRules = append(toolRules, r)
		}
	}
	if len(toolRules) != 1 {
		t.Fatalf("merged model_tools rules = %+v, want exactly 1 rule for api.anthropic.com", toolRules)
	}
	r := toolRules[0]
	if r.Target != "api.anthropic.com" || r.Layer != "profile:strict" {
		t.Fatalf("rule target/layer = (%q, %q), want (api.anthropic.com, profile:strict)", r.Target, r.Layer)
	}
	if want := []string{"code_execution", "web_fetch"}; len(r.Tools) != len(want) || r.Tools[0] != want[0] || r.Tools[1] != want[1] {
		t.Fatalf("rule tools = %v, want %v", r.Tools, want)
	}
}
