package grant

import (
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestLockdownLayerSemantics(t *testing.T) {
	now := time.Date(2026, 11, 29, 7, 0, 0, 0, time.UTC)
	lanTrue := true
	layers := []api.Layer{
		{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Preset: "open"},
			Network: &api.LayerNetwork{
				Allow:   []string{"broad.example.com", "deny-me.example.com"},
				Unknown: "allow",
				LAN:     &lanTrue,
			},
			Lock: &api.Lock{
				Sandbox: &api.LayerSandbox{Preset: "open"},
			},
		},
		{
			Kind: api.LayerSession,
			Network: &api.LayerNetwork{
				Allow: []string{"session-allow.example.com"},
				Deny:  []string{"deny-me.example.com"},
			},
		},
		LockdownLayer(),
	}

	pol, err := Merge(layers, MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("Merge with lockdown: %v", err)
	}
	if pol.Sandbox.Preset != "locked" || pol.ValueSources["sandbox.preset"] != "lockdown" {
		t.Errorf("preset = %q (%s), want locked (lockdown)", pol.Sandbox.Preset, pol.ValueSources["sandbox.preset"])
	}
	if pol.Network.Unknown != "deny" || pol.ValueSources["network.unknown"] != "lockdown" {
		t.Errorf("unknown = %q (%s), want deny (lockdown)", pol.Network.Unknown, pol.ValueSources["network.unknown"])
	}
	if pol.Network.LAN == nil || *pol.Network.LAN {
		t.Errorf("lan = %v, want false during lockdown", pol.Network.LAN)
	}

	// Unknown site is refused immediately.
	if d := Decide(pol, string(api.DoorNet), "random.example.org", "", now); d.Action != "deny" || !d.IsUnknown {
		t.Errorf("Decide(unknown) = %+v, want unknown deny", d)
	}
	// Session allow is paused during lockdown.
	if d := Decide(pol, string(api.DoorNet), "session-allow.example.com", "", now); d.Action != "deny" {
		t.Errorf("Decide(session-allow) = %+v, want deny (paused by lockdown)", d)
	}
	// Session deny of a host allowed by a broader layer still holds during lockdown (spec 8.8).
	if d := Decide(pol, string(api.DoorNet), "deny-me.example.com", "", now); d.Action != "deny" || d.Layer != "session" {
		t.Errorf("Decide(deny-me) = %+v, want deny from session", d)
	}
	// LayersHash excludes lockdown and session layers.
	withoutLockdown := layers[:2]
	if h1, h2 := LayersHash(layers), LayersHash(withoutLockdown); h1 != h2 {
		t.Errorf("LayersHash changed with lockdown layer: %s vs %s", h1, h2)
	}

	// Lifting lockdown restores session allow immediately because session layer stayed intact.
	lifted := ReplaceConfigLayers(pol.Layers, layers[:1], boolP(false))
	if HasLockdownLayer(lifted) {
		t.Fatal("HasLockdownLayer true after lifting")
	}
	polLifted, err := Merge(lifted, MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("Merge after lifting lockdown: %v", err)
	}
	if d := Decide(polLifted, string(api.DoorNet), "session-allow.example.com", "", now); d.Action != "allow" || d.Layer != "session" {
		t.Errorf("Decide(session-allow after lift) = %+v, want allow from session", d)
	}
}
