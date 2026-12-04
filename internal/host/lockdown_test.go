package host

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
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

func TestApplyHostLockdownReportsCorruptManifestAndAdmitSyncsLockdown(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))

	// 1. Corrupt manifest is recorded in res.Failed instead of silently skipped.
	corruptID := "corl2345"
	if err := os.MkdirAll(paths.SessionDir(corruptID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Manifest(corruptID), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ApplyHostLockdown(true)
	if err != nil {
		t.Fatalf("ApplyHostLockdown(true): %v", err)
	}
	if !slices.Contains(res.Failed, corruptID) {
		t.Fatalf("ApplyHostLockdown Failed = %v, want %s", res.Failed, corruptID)
	}
	_ = os.RemoveAll(paths.SessionDir(corruptID))

	// 2. admitSandboxWith syncs host lockdown under place.lock even when m was
	// built while lockdown was disabled, and SetHostLockdown serialises with place.lock.
	pol, err := mergeHostLayersWithFloor([]api.Layer{{
		Kind:    api.LayerAll,
		Sandbox: &api.LayerSandbox{Wall: "process", Preset: "open"},
		Network: &api.LayerNetwork{Unknown: "allow"},
	}}, "process", false)
	if err != nil {
		t.Fatal(err)
	}
	m := &Manifest{
		Schema: 1,
		ID:     "adml2345",
		Name:   "admit-lockdown",
		Limits: Limits{MemoryMax: 256 << 20},
		Layers: pol.Layers,
		Policy: pol,
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess, Preset: "open", Unknown: "allow"},
	}
	if err := admitSandbox(m); err != nil {
		t.Fatalf("admitSandbox under host lockdown: %v", err)
	}
	reloaded, err := LoadManifest(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !grant.HasLockdownLayer(reloaded.Layers) {
		t.Fatal("admitSandbox did not apply active host lockdown before saving manifest")
	}

	// SetHostLockdown must serialise behind place.lock.
	unlockPlace, err := lockPlace()
	if err != nil {
		t.Fatal(err)
	}
	setDone := make(chan error, 1)
	go func() { setDone <- SetHostLockdown(false) }()
	select {
	case err := <-setDone:
		unlockPlace()
		t.Fatalf("SetHostLockdown bypassed place.lock: %v", err)
	case <-time.After(60 * time.Millisecond):
	}
	unlockPlace()
	if err := <-setDone; err != nil {
		t.Fatalf("SetHostLockdown after place unlock: %v", err)
	}

	// Corrupt lockdown.json makes admitSandbox fail closed with lockdown_unreadable.
	if err := os.WriteFile(paths.LockdownFile(), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	m2 := &Manifest{
		Schema: 1,
		ID:     "admu2345",
		Name:   "admit-unreadable",
		Limits: Limits{MemoryMax: 256 << 20},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess, Preset: "open"},
	}
	if err := admitSandbox(m2); !isProtoErrorCode(err, "lockdown_unreadable") {
		t.Fatalf("admitSandbox on corrupt lockdown.json = %v, want lockdown_unreadable", err)
	}
}

// TestHostLockdownFailClosedSerialisedAndReportsStoppedUpdates verifies Agy #6,
// Codex #7, and Codex #8.
func TestHostLockdownFailClosedSerialisedAndReportsStoppedUpdates(t *testing.T) {
	home := testhome.TempDir(t, "lkdn-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	// 1. Non-ErrNotExist read failure fails closed (true) instead of false.
	if err := SetHostLockdown(true); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		p := paths.LockdownFile()
		if err := os.Chmod(p, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
		if !HostLockdownEnabled() {
			t.Fatal("HostLockdownEnabled() = false on unreadable lockdown.json, want true (fail closed)")
		}
		if _, err := hostLockdownState(); err == nil {
			t.Fatal("hostLockdownState() returned nil error on unreadable lockdown.json")
		}
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 2. ApplyHostLockdown reports updated stopped walled session IDs in res.Updated
	// and serialises behind lockHostLockdown.
	const id = "lkst2345"
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   "stopped-walled",
		Agent:  AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Status: Status{State: StateStopped},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess, Preset: "balanced"},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	unlock, err := lockHostLockdown()
	if err != nil {
		t.Fatal(err)
	}
	applyDone := make(chan struct{})
	var res api.PolicyLockdownResult
	var applyErr error
	go func() {
		defer close(applyDone)
		res, applyErr = ApplyHostLockdown(true)
	}()
	select {
	case <-applyDone:
		unlock()
		t.Fatal("ApplyHostLockdown bypassed host lockdown lock")
	case <-time.After(60 * time.Millisecond):
	}
	unlock()
	select {
	case <-applyDone:
	case <-time.After(5 * time.Second):
		t.Fatal("ApplyHostLockdown did not complete after releasing lock")
	}
	if applyErr != nil {
		t.Fatalf("ApplyHostLockdown: %v", applyErr)
	}
	if !slices.Contains(res.Updated, id) {
		t.Fatalf("ApplyHostLockdown Updated = %v, want stopped session %s", res.Updated, id)
	}

	// 3. cloneLayers deep-clones nested pointers/slices/maps without dropping data.
	lan := true
	budget := int64(42)
	orig := []api.Layer{{
		Kind:    api.LayerAll,
		Sandbox: &api.LayerSandbox{Preset: "balanced", Env: map[string]string{"A": "1"}, Host: []string{"h1"}},
		Network: &api.LayerNetwork{Allow: []string{"a.example"}, LAN: &lan, ModelBudget: &budget, ModelTools: map[string][]string{"m": {"t1"}}},
	}}
	cp := cloneLayers(orig)
	*cp[0].Network.LAN = false
	cp[0].Network.ModelTools["m"][0] = "mutated"
	cp[0].Sandbox.Env["A"] = "2"
	if !*orig[0].Network.LAN || orig[0].Network.ModelTools["m"][0] != "t1" || orig[0].Sandbox.Env["A"] != "1" {
		t.Fatal("cloneLayers aliased mutable nested state")
	}
}
