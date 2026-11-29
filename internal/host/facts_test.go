package host

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
)

func TestFactsSnapshotAndDrainAndBattery(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))

	// Seed wall probe cache so Facts() stays fast and deterministic.
	probes := []wall.Probe{
		{Driver: "cloud-hypervisor", Level: wall.MicroVM, OK: true, Version: "55.0"},
		{Driver: "gvisor", Level: wall.GVisor, OK: true, Version: "2026"},
	}
	if err := wall.WriteCache(paths.WallProbes(), BootID(), version.Version, probes); err != nil {
		t.Fatalf("WriteCache: %v", err)
	}

	// Synthetic power_supply on battery.
	psDir := t.TempDir()
	bat := filepath.Join(psDir, "BAT0")
	if err := os.MkdirAll(bat, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bat, "type"), []byte("Battery\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bat, "status"), []byte("Discharging\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	origPS := powerSupplyRoot
	powerSupplyRoot = psDir
	t.Cleanup(func() { powerSupplyRoot = origPS })

	if err := writeDrainMark("kernel upgrade"); err != nil {
		t.Fatalf("writeDrainMark: %v", err)
	}

	f := Facts()
	if f.OS != runtime.GOOS || f.Arch != runtime.GOARCH {
		t.Errorf("OS/Arch = %s/%s, want %s/%s", f.OS, f.Arch, runtime.GOOS, runtime.GOARCH)
	}
	if f.Level != api.LevelMicroVM {
		t.Errorf("Level = %q, want microvm", f.Level)
	}
	if !f.OnBattery {
		t.Error("OnBattery = false, want true")
	}
	if f.Draining != "kernel upgrade" {
		t.Errorf("Draining = %q, want kernel upgrade", f.Draining)
	}
	foundDrain, foundBat := false, false
	for _, h := range f.Health {
		if h.ID == "drain" && h.Severity == "blocks_new" {
			foundDrain = true
		}
		if h.ID == "on-battery" && h.Severity == "warn" {
			foundBat = true
		}
	}
	if !foundDrain || !foundBat {
		t.Errorf("Health = %+v, want drain(blocks_new) and on-battery(warn)", f.Health)
	}
}

func TestManifestPreservesPlacementFieldsInInfo(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	id := NewID()
	now := time.Now().UTC()
	m := &Manifest{
		Schema:      1,
		ID:          id,
		Name:        "auto-demo",
		CreatedAt:   now,
		HostVersion: version.Version,
		Agent:       AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:         home,
		Run:         Runtime{Socket: paths.Socket(id), BootID: BootID()},
		Status:      Status{State: StateIdle, Since: now},
		PlacedBy:    "auto",
		PlaceReason: "awake, image cached, most room",
	}
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := LoadManifest(id)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if loaded.PlacedBy != "auto" || loaded.PlaceReason != "awake, image cached, most room" {
		t.Fatalf("loaded placement = (%q, %q)", loaded.PlacedBy, loaded.PlaceReason)
	}
	info := infoFrom(loaded, false)
	if info.PlacedBy != "auto" || info.PlaceReason != "awake, image cached, most room" {
		t.Fatalf("infoFrom placement = (%q, %q)", info.PlacedBy, info.PlaceReason)
	}
}

func TestBridgeHostFactsOp(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))
	_ = wall.WriteCache(paths.WallProbes(), BootID(), version.Version, []wall.Probe{
		{Driver: "gvisor", Level: wall.GVisor, OK: true},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var got proto.Response
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	br := &bridge{w: proto.NewWriter(pw)}

	done := make(chan error, 1)
	go func() {
		f, rerr := proto.Read(bufio.NewReader(pr))
		if rerr != nil {
			done <- rerr
			return
		}
		done <- json.Unmarshal(f.Payload, &got)
	}()

	if !br.handleSandbox(proto.Request{ID: 7, Op: api.OpHostFacts}) {
		t.Fatal("handleSandbox did not handle host.facts")
	}
	_ = pw.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("read reply: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for host.facts reply")
	}
	if !got.OK {
		t.Fatalf("host.facts failed: %+v", got.Error)
	}
	var facts api.HostFacts
	if err := json.Unmarshal(got.Result, &facts); err != nil {
		t.Fatalf("unmarshal HostFacts: %v", err)
	}
	if facts.Level != api.LevelGVisor || facts.Arch != runtime.GOARCH {
		t.Errorf("facts = %+v, want level=gvisor arch=%s", facts, runtime.GOARCH)
	}
}
