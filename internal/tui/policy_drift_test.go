package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/keymap"
)

func TestSessionRowAndDetailShowPolicyChangedWhenDrifted(t *testing.T) {
	be := newFakeBackend()
	var s client.Settings
	s.UI.Motion = "off"
	s.Sandbox.Preset = "balanced"
	s.Network.Deny = []string{"edited.example.com"}
	be.customSettings = &s

	h := client.Host{Name: "box", SSH: "dev@box"}
	layersMatching, _, _, err := client.BuildConfigLayers(s, &h, "", "", nil)
	if err != nil {
		t.Fatalf("BuildConfigLayers: %v", err)
	}
	matchingHash := grant.LayersHash(layersMatching)

	be.hosts = []client.Host{h}
	be.state["box"] = &fakeHost{
		sessions: []client.Session{
			{
				ID:         "s-drift",
				Name:       "drifted",
				Agent:      "claude",
				Cwd:        "/work",
				State:      api.StateWorking,
				Alive:      true,
				Since:      ago(time.Minute),
				CreatedAt:  ago(2 * time.Minute),
				LayersHash: "0000000000000000000000000000000000000000000000000000000000000000",
				Wall:       &api.WallInfo{Level: api.LevelProcess, Driver: "bwrap"},
			},
			{
				ID:         "s-clean",
				Name:       "clean",
				Agent:      "claude",
				Cwd:        "/work",
				State:      api.StateWorking,
				Alive:      true,
				Since:      ago(2 * time.Minute),
				CreatedAt:  ago(3 * time.Minute),
				LayersHash: matchingHash,
				Wall:       &api.WallInfo{Level: api.LevelProcess, Driver: "bwrap"},
			},
		},
	}

	hs := newHarness(t, be, 120, 28)
	out := ansi.Strip(hs.m.View().Content)
	if !strings.Contains(out, "~ drifted") {
		t.Errorf("drifted row missing ~ mark:\n%s", out)
	}
	if !strings.Contains(out, "policy changed: apply") {
		t.Errorf("detail line for drifted session missing 'policy changed: apply':\n%s", out)
	}

	hs.m.moveSel(1)
	outClean := ansi.Strip(hs.m.View().Content)
	if strings.Contains(outClean, "~ clean") {
		t.Errorf("clean row unexpectedly showed ~ mark:\n%s", outClean)
	}
	if strings.Contains(outClean, "policy changed: apply") {
		t.Errorf("detail line for clean session unexpectedly showed 'policy changed: apply':\n%s", outClean)
	}
}

func TestPaletteIncludesPolicyLockdownUnbound(t *testing.T) {
	entries := keymap.Resolve(nil)
	found := false
	for _, e := range entries {
		if e.Command == "policy: lockdown" {
			found = true
			if len(e.Keys) != 0 {
				t.Errorf("policy: lockdown keys = %v, want unbound by default", e.Keys)
			}
		}
	}
	if !found {
		t.Fatal("policy: lockdown missing from launcher keymap/palette")
	}
}
