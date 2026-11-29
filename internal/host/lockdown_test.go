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

func TestHostLockdownPersistsAndAppliesToNewStarts(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)

	if HostLockdownEnabled() {
		t.Fatal("HostLockdownEnabled true before setting")
	}
	if err := SetHostLockdown(true); err != nil {
		t.Fatalf("SetHostLockdown(true): %v", err)
	}
	if !HostLockdownEnabled() {
		t.Fatal("HostLockdownEnabled false after SetHostLockdown(true)")
	}

	// A new walled session started with open preset and a session allow still
	// receives the lockdown layer automatically (even from another laptop).
	rpol, err := resolveWalledPolicy(NewArgs{
		Layers: []api.Layer{
			{
				Kind:    api.LayerAll,
				Sandbox: &api.LayerSandbox{Preset: "open"},
				Network: &api.LayerNetwork{Unknown: "allow", Allow: []string{"broad.example.com"}},
			},
			{
				Kind: api.LayerSession,
				Network: &api.LayerNetwork{
					Allow: []string{"sess-allow.example.com"},
					Deny:  []string{"broad.example.com"},
				},
			},
		},
	}, "s1", "claude", walledSettings{})
	if err != nil {
		t.Fatalf("resolveWalledPolicy under host lockdown: %v", err)
	}
	if !grant.HasLockdownLayer(rpol.layers) {
		t.Fatal("expected lockdown layer on new session started under host lockdown")
	}
	if rpol.preset != "locked" || rpol.unknown != "deny" {
		t.Errorf("preset=%q unknown=%q, want locked/deny", rpol.preset, rpol.unknown)
	}
	if d := grant.Decide(rpol.policy, string(api.DoorNet), "sess-allow.example.com", "", time.Now()); d.Action != "deny" {
		t.Errorf("Decide(sess-allow under lockdown) = %+v, want deny", d)
	}
	if d := grant.Decide(rpol.policy, string(api.DoorNet), "broad.example.com", "", time.Now()); d.Action != "deny" || d.Layer != "session" {
		t.Errorf("Decide(broad denied by session under lockdown) = %+v, want session deny", d)
	}

	// Lifting removes lockdown.json cleanly.
	if err := SetHostLockdown(false); err != nil {
		t.Fatalf("SetHostLockdown(false): %v", err)
	}
	if HostLockdownEnabled() {
		t.Fatal("HostLockdownEnabled true after SetHostLockdown(false)")
	}
}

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

func TestStoppedWalledManifestSyncsLockdownOnApplyAndWake(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)

	layers := []api.Layer{
		{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Wall: "process", Preset: "open"},
			Network: &api.LayerNetwork{Unknown: "allow", Hold: "15s", MinReleaseAge: "14d"},
		},
		{
			Kind:    api.LayerSession,
			Network: &api.LayerNetwork{Allow: []string{"sess.example.com"}},
		},
	}
	pol, err := mergeHostLayersWithFloor(layers, "process", false)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	m := &Manifest{
		Schema: 1,
		ID:     "stop2345",
		Name:   "stopped-box",
		Agent:  AgentInfo{Kind: "claude"},
		Status: Status{State: StateStopped, Since: time.Now().UTC()},
		Layers: pol.Layers,
		Policy: pol,
		Wall: &WallRecord{
			Level:         "process",
			Driver:        "bwrap",
			Floor:         "process",
			Preset:        "open",
			Unknown:       "allow",
			Hold:          "15s",
			MinReleaseAge: "14d",
			PolicyTOML:    grant.BuildEgressTOML(pol, "stopped-box", "claude"),
		},
	}
	if err := m.Save(); err != nil {
		t.Fatalf("m.Save: %v", err)
	}

	// 1. ApplyHostLockdown(true) updates stopped walled manifest on disk.
	if _, err := ApplyHostLockdown(true); err != nil {
		t.Fatalf("ApplyHostLockdown(true): %v", err)
	}
	reloaded, err := LoadManifest("stop2345")
	if err != nil {
		t.Fatalf("LoadManifest after lockdown: %v", err)
	}
	if !grant.HasLockdownLayer(reloaded.Layers) {
		t.Fatal("stopped walled manifest missing lockdown layer after ApplyHostLockdown(true)")
	}
	if reloaded.Wall.Preset != "locked" || reloaded.Wall.Unknown != "deny" {
		t.Errorf("stopped manifest wall = %+v, want preset=locked unknown=deny", reloaded.Wall)
	}

	// 2. A stopped manifest without lockdown synced on wake (startAgain path)
	// picks up active HostLockdownEnabled().
	stale := *m
	stale.ID = "wake2345"
	if changed, err := SyncManifestLockdown(&stale, HostLockdownEnabled()); err != nil || !changed {
		t.Fatalf("SyncManifestLockdown on wake: changed=%v err=%v, want true/nil", changed, err)
	}
	if !grant.HasLockdownLayer(stale.Layers) {
		t.Fatal("SyncManifestLockdown did not add lockdown layer on wake")
	}

	// 3. ApplyHostLockdown(false) removes lockdown layer from stopped manifest.
	if _, err := ApplyHostLockdown(false); err != nil {
		t.Fatalf("ApplyHostLockdown(false): %v", err)
	}
	reloaded, err = LoadManifest("stop2345")
	if err != nil {
		t.Fatalf("LoadManifest after lift: %v", err)
	}
	if grant.HasLockdownLayer(reloaded.Layers) {
		t.Fatal("stopped walled manifest stayed locked after ApplyHostLockdown(false)")
	}
	if reloaded.Wall.Preset != "open" || reloaded.Wall.Unknown != "allow" {
		t.Errorf("stopped manifest after lift = %+v, want preset=open unknown=allow", reloaded.Wall)
	}

	// 4. Removing optional fields in ReplaceConfigLayersInManifest clears m.Wall metadata.
	if _, _, err := ReplaceConfigLayersInManifest(reloaded, api.PolicyReplaceArgs{
		ID: reloaded.ID,
		Layers: []api.Layer{{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Wall: "process", Preset: "balanced"},
		}},
	}); err != nil {
		t.Fatalf("ReplaceConfigLayersInManifest clear optional: %v", err)
	}
	if reloaded.Wall.Hold != "" || reloaded.Wall.MinReleaseAge != "7d" {
		t.Errorf("removed optional network fields did not reset on m.Wall: hold=%q min_age=%q (want \"\", \"7d\")", reloaded.Wall.Hold, reloaded.Wall.MinReleaseAge)
	}
}
