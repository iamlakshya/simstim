package host

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestReplaceConfigLayersCASAndNextStartWall(t *testing.T) {
	initial := []api.Layer{
		{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Wall: "process", Preset: "open"},
			Network: &api.LayerNetwork{Allow: []string{"a.example.com"}},
		},
		{
			Kind:    api.LayerSession,
			Network: &api.LayerNetwork{Deny: []string{"blocked-sess.example.com"}},
		},
	}
	pol, err := mergeHostLayersWithFloor(initial, "process", false)
	if err != nil {
		t.Fatalf("merge initial: %v", err)
	}
	m := &Manifest{
		ID:     "s1",
		Name:   "auth-fix",
		Layers: pol.Layers,
		Policy: pol,
		Wall: &WallRecord{
			Level:  "process",
			Driver: "bwrap",
			Floor:  "process",
			Preset: "open",
		},
	}

	// Out-of-order / stale hash replace is refused with hash_mismatch carrying current hash.
	_, _, err = ReplaceConfigLayersInManifest(m, api.PolicyReplaceArgs{
		ID:           "s1",
		ExpectedHash: "deadbeef",
		Layers: []api.Layer{{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Wall: "microvm", Preset: "balanced"},
		}},
	})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "hash_mismatch" {
		t.Fatalf("stale replace err = %v, want hash_mismatch proto.Error", err)
	}
	var dm map[string]string
	_ = json.Unmarshal(pe.Data, &dm)
	if dm["layers_hash"] != pol.LayersHash {
		t.Fatalf("hash_mismatch data.layers_hash = %q, want %q", dm["layers_hash"], pol.LayersHash)
	}

	// Replace with matching hash raises sandbox.wall to microvm: running level
	// stays "process", NextStart names sandbox.wall=microvm, and fillWallInfo
	// reports NextLevel="microvm" while session deny stays intact.
	nextStart, _, err := ReplaceConfigLayersInManifest(m, api.PolicyReplaceArgs{
		ID:           "s1",
		ExpectedHash: pol.LayersHash,
		Layers: []api.Layer{{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Wall: "microvm", Preset: "balanced"},
			Network: &api.LayerNetwork{Deny: []string{"x.example.com"}},
		}},
	})
	if err != nil {
		t.Fatalf("ReplaceConfigLayersInManifest: %v", err)
	}
	if m.Wall.Level != "process" {
		t.Errorf("running Wall.Level changed to %q, want process", m.Wall.Level)
	}
	if m.Policy.Sandbox.Wall != "microvm" {
		t.Errorf("m.Policy.Sandbox.Wall = %q, want microvm", m.Policy.Sandbox.Wall)
	}
	if len(nextStart) == 0 || nextStart[0] != "sandbox.wall=microvm" {
		t.Errorf("nextStart = %v, want sandbox.wall=microvm", nextStart)
	}
	var info SessionInfo
	fillWallInfo(&info, m)
	if info.Wall == nil || info.Wall.Level != "process" || info.Wall.NextLevel != "microvm" {
		t.Errorf("fillWallInfo wall = %+v, want Level=process NextLevel=microvm", info.Wall)
	}
}

func TestReplaceConfigLayersEmptySliceClearsConfigLayersAndNilPreserves(t *testing.T) {
	initial := []api.Layer{
		{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Wall: "process", Preset: "balanced"},
			Network: &api.LayerNetwork{Allow: []string{"old.example.com"}},
		},
		{
			Kind:    api.LayerSession,
			Sandbox: &api.LayerSandbox{Preset: "balanced"},
			Network: &api.LayerNetwork{Unknown: "deny", Deny: []string{"session-deny.example.com"}},
		},
	}
	pol, err := mergeHostLayersWithFloor(initial, "process", false)
	if err != nil {
		t.Fatal(err)
	}
	if d := grant.Decide(pol, string(api.DoorNet), "old.example.com", "", time.Now()); d.Action != "allow" {
		t.Fatalf("initial Decide(old.example.com) = %+v, want allow", d)
	}
	base := &Manifest{
		ID:     "empl2345",
		Name:   "empty-layers",
		Layers: pol.Layers,
		Policy: pol,
		Wall:   &WallRecord{Level: "process", Driver: "bwrap", Floor: "process", Preset: "balanced", Unknown: "deny"},
	}

	// 1. Explicitly empty slice clears existing config layers while preserving session layers.
	m1 := *base
	m1.Layers = cloneLayers(base.Layers)
	if _, _, err := ReplaceConfigLayersInManifest(&m1, api.PolicyReplaceArgs{
		ID:     m1.ID,
		Layers: []api.Layer{},
	}); err != nil {
		t.Fatalf("ReplaceConfigLayersInManifest(empty slice): %v", err)
	}
	for _, l := range m1.Layers {
		if grant.IsConfigLayer(l.Kind) {
			t.Fatalf("explicitly empty Layers left config layer behind: %+v", m1.Layers)
		}
	}
	if d := grant.Decide(m1.Policy, string(api.DoorNet), "old.example.com", "", time.Now()); d.Action != "deny" {
		t.Fatalf("old config allow survived empty Layers replacement: %+v", d)
	}
	if d := grant.Decide(m1.Policy, string(api.DoorNet), "session-deny.example.com", "", time.Now()); d.Action != "deny" || d.Layer != "session" {
		t.Fatalf("session layer not preserved after empty Layers replacement: %+v", d)
	}

	// 2. Omitted (nil) Layers with Lockdown update preserves existing config layers.
	m2 := *base
	m2.Layers = cloneLayers(base.Layers)
	en := true
	if _, _, err := ReplaceConfigLayersInManifest(&m2, api.PolicyReplaceArgs{
		ID:       m2.ID,
		Layers:   nil,
		Lockdown: &en,
	}); err != nil {
		t.Fatalf("ReplaceConfigLayersInManifest(nil Layers, Lockdown): %v", err)
	}
	hasAll := false
	for _, l := range m2.Layers {
		if l.Kind == api.LayerAll {
			hasAll = true
		}
	}
	if !hasAll || !grant.HasLockdownLayer(m2.Layers) {
		t.Fatalf("nil Layers lockdown update did not preserve config layer and add lockdown: %+v", m2.Layers)
	}
}
