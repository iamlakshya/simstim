package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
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

	if !br.handleSandbox(ctx, proto.Request{ID: 7, Op: api.OpHostFacts}) {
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

func listenFakeSessionSocket(t *testing.T, id string) {
	t.Helper()
	sock := paths.Socket(id)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen %s: %v", sock, err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = os.Remove(sock)
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
}

func TestFactsAndAdmissionShareRoomAndSandboxCount(t *testing.T) {
	home := t.TempDir()
	rtDir, err := os.MkdirTemp("", "ss-facts-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rtDir) })
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", rtDir)

	if err := wall.WriteCache(paths.WallProbes(), BootID(), version.Version, []wall.Probe{
		{Driver: "cloud-hypervisor", Level: wall.MicroVM, OK: true},
	}); err != nil {
		t.Fatal(err)
	}

	const hostLimit int64 = 4 << 30
	origLimit := admitMemoryLimit
	admitMemoryLimit = func() int64 { return hostLimit }
	t.Cleanup(func() { admitMemoryLimit = origLimit })

	unitFor := func(id string) string { return brand.Name + "-s-" + id + ".service" }
	liveUnits := map[string]bool{
		unitFor("exitunit"): true,
		unitFor("errunit2"): true,
		unitFor("rununit2"): true,
		unitFor("oldboot2"): true,
	}
	origUnitExists := unitCgroupExists
	unitCgroupExists = func(unit string) bool { return liveUnits[unit] }
	t.Cleanup(func() { unitCgroupExists = origUnitExists })

	now := time.Now().UTC()
	boot := BootID()
	saveM := func(m *Manifest) {
		t.Helper()
		if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
			t.Fatal(err)
		}
		b, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.Manifest(m.ID), append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Exited-but-open walled sessions (socket alive, or systemd unit still
	// open for resume) must NOT reserve room or increment Sandboxes.
	listenFakeSessionSocket(t, "exitsock")
	saveM(&Manifest{
		Schema: 1, ID: "exitsock", Name: "exited-sock", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateExited, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	saveM(&Manifest{
		Schema: 1, ID: "exitunit", Name: "exited-unit", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30},
		Run:    Runtime{BootID: boot, Unit: unitFor("exitunit")},
		Status: Status{State: StateExited, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Errored, stopped, and lost walled sessions must NOT reserve room.
	saveM(&Manifest{
		Schema: 1, ID: "errunit2", Name: "errored-unit", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30},
		Run:    Runtime{BootID: boot, Unit: unitFor("errunit2")},
		Status: Status{State: StateErrored, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	saveM(&Manifest{
		Schema: 1, ID: "stopped2", Name: "stopped", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateStopped, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	saveM(&Manifest{
		Schema: 1, ID: "lostone2", Name: "lost", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateLost, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Running walled session (live socket, no systemd unit): counts (+1 GiB).
	listenFakeSessionSocket(t, "runsock2")
	saveM(&Manifest{
		Schema: 1, ID: "runsock2", Name: "running-sock", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Running walled session (live systemd unit): counts (+512 MiB).
	saveM(&Manifest{
		Schema: 1, ID: "rununit2", Name: "running-unit", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 512 << 20},
		Run:    Runtime{BootID: boot, Unit: unitFor("rununit2")},
		Status: Status{State: StateIdle, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Recently-starting walled session (no unit/socket yet): counts (+512 MiB).
	saveM(&Manifest{
		Schema: 1, ID: "startnew", Name: "starting-new", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 512 << 20, Declared: 512 << 20},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateStarting, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Stale starting session (> 2m ago, no unit/socket): must NOT count.
	stale := now.Add(-5 * time.Minute)
	saveM(&Manifest{
		Schema: 1, ID: "startold", Name: "starting-stale", CreatedAt: stale, UpdatedAt: stale,
		Limits: Limits{MemoryMax: 2 << 30, Declared: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateStarting, Since: stale},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Child session sharing a sandbox (SandboxOf) must NOT count.
	listenFakeSessionSocket(t, "childsb2")
	saveM(&Manifest{
		Schema: 1, ID: "childsb2", Name: "child", SandboxOf: "runsock2", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Old-boot session must NOT count.
	if boot != "" {
		saveM(&Manifest{
			Schema: 1, ID: "oldboot2", Name: "old-boot", CreatedAt: now, UpdatedAt: now,
			Limits: Limits{MemoryMax: 2 << 30},
			Run:    Runtime{BootID: "different-boot-id", Unit: unitFor("oldboot2")},
			Status: Status{State: StateWorking, Since: now},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		})
	}

	const wantReserved int64 = (1 << 30) + (512 << 20) + (512 << 20) // 2 GiB
	const wantRoom int64 = hostLimit - wantReserved                  // 2 GiB

	f := Facts()
	admitReserved, admitCount := reservedSandboxFootprint(boot, "", time.Now().UTC())
	if f.MemReserved != wantReserved || admitReserved != wantReserved {
		t.Fatalf("reserved: facts=%d admit=%d, want %d", f.MemReserved, admitReserved, wantReserved)
	}
	if f.Room != wantRoom || hostLimit-admitReserved != f.Room {
		t.Fatalf("room: facts=%d admit=%d, want %d", f.Room, hostLimit-admitReserved, wantRoom)
	}
	if f.Sandboxes != 3 || admitCount != 3 {
		t.Fatalf("sandboxes: facts=%d admit=%d, want 3", f.Sandboxes, admitCount)
	}

	// Admission agrees with Facts().Room: > Room fails with no_room; == Room fits.
	tooBig := &Manifest{
		Schema: 1, ID: "admitbig", Name: "too-big", CreatedAt: now,
		Limits: Limits{MemoryMax: wantRoom + (1 << 20)},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	var pe *proto.Error
	if err := admitSandbox(tooBig); !errors.As(err, &pe) || pe.Code != "no_room" {
		t.Fatalf("admitSandbox(Room+1MiB) = %v, want no_room", err)
	}

	exactFit := &Manifest{
		Schema: 1, ID: "admitfit", Name: "exact-fit", CreatedAt: now,
		Limits: Limits{MemoryMax: wantRoom},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := admitSandbox(exactFit); err != nil {
		t.Fatalf("admitSandbox(Room) = %v, want nil", err)
	}

	after := Facts()
	if after.Room != 0 || after.Sandboxes != 4 {
		t.Fatalf("after admitting exactFit: room=%d sandboxes=%d, want room=0 sandboxes=4", after.Room, after.Sandboxes)
	}
}

func TestFactsWithOnlyExitedOpenWalledSessionHasFullRoom(t *testing.T) {
	home := t.TempDir()
	rtDir, err := os.MkdirTemp("", "ss-exited-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rtDir) })
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", rtDir)

	if err := wall.WriteCache(paths.WallProbes(), BootID(), version.Version, []wall.Probe{
		{Driver: "cloud-hypervisor", Level: wall.MicroVM, OK: true},
	}); err != nil {
		t.Fatal(err)
	}

	// Reproduces host-a: 2.8 GiB session cap with one exited-but-open walled
	// session holding a 2.8 GiB cap and a live unit/socket kept for resume.
	const cap28GiB int64 = 2979004416
	origLimit := admitMemoryLimit
	admitMemoryLimit = func() int64 { return cap28GiB }
	t.Cleanup(func() { admitMemoryLimit = origLimit })

	keptUnit := brand.Name + "-s-kept2222.service"
	origUnitExists := unitCgroupExists
	unitCgroupExists = func(unit string) bool { return unit == keptUnit }
	t.Cleanup(func() { unitCgroupExists = origUnitExists })

	now := time.Now().UTC()
	listenFakeSessionSocket(t, "kept2222")
	m := &Manifest{
		Schema: 1, ID: "kept2222", Name: "repo-ok", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: cap28GiB},
		Run:    Runtime{BootID: BootID(), Unit: keptUnit},
		Status: Status{State: StateExited, Since: now, Source: "guest", Claimed: true},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
		t.Fatal(err)
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	f := Facts()
	if f.MemReserved != 0 || f.Room != cap28GiB || f.Sandboxes != 0 {
		t.Fatalf("facts with only exited session = (reserved=%d room=%d sandboxes=%d), want (0, %d, 0)",
			f.MemReserved, f.Room, f.Sandboxes, cap28GiB)
	}

	// A 1 GiB microvm fits cleanly.
	req := &Manifest{
		Schema: 1, ID: "next2222", Name: "next-vm", CreatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
	}
	if err := admitSandbox(req); err != nil {
		t.Fatalf("admitSandbox(1GiB microvm) = %v, want nil", err)
	}
}

func TestFactsAndAdmissionCountLiveStatusSequenceErroredSandbox(t *testing.T) {
	home := t.TempDir()
	rtDir, err := os.MkdirTemp("", "ss-oscerr-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rtDir) })
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", rtDir)

	if err := wall.WriteCache(paths.WallProbes(), BootID(), version.Version, []wall.Probe{
		{Driver: "process", Level: wall.Process, OK: true},
	}); err != nil {
		t.Fatal(err)
	}

	const hostLimit int64 = 4 << 30
	origLimit := admitMemoryLimit
	admitMemoryLimit = func() int64 { return hostLimit }
	t.Cleanup(func() { admitMemoryLimit = origLimit })

	unit133 := brand.Name + "-s-oscu2222.service"
	unitDead := brand.Name + "-s-deaderr2.service"
	origUnitExists := unitCgroupExists
	unitCgroupExists = func(unit string) bool { return unit == unit133 || unit == unitDead }
	t.Cleanup(func() { unitCgroupExists = origUnitExists })

	now := time.Now().UTC()
	boot := BootID()
	saveM := func(m *Manifest) {
		t.Helper()
		if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
			t.Fatal(err)
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
	}

	// Live sandbox with OSC 133 error on a systemd unit: counts (+1 GiB).
	saveM(&Manifest{
		Schema: 1, ID: "oscu2222", Name: "shell-err", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Run:    Runtime{BootID: boot, Unit: unit133},
		Status: Status{State: StateErrored, Source: api.SourceOSC133, Reason: "exit 1", Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Live sandbox with OSC 7501 error on a non-systemd live socket: counts (+1 GiB).
	listenFakeSessionSocket(t, "oscs2222")
	saveM(&Manifest{
		Schema: 1, ID: "oscs2222", Name: "prog-err", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateErrored, Source: api.SourceOSC7501, Reason: "build failed", Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Actually ended sandbox (process exit error): must NOT reserve room.
	saveM(&Manifest{
		Schema: 1, ID: "deaderr2", Name: "ended-err", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30},
		Run:    Runtime{BootID: boot, Unit: unitDead},
		Status: Status{State: StateErrored, Source: "process", Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	const wantReserved int64 = 2 << 30
	const wantRoom int64 = hostLimit - wantReserved

	f := Facts()
	admitReserved, admitCount := reservedSandboxFootprint(boot, "", time.Now().UTC())
	if f.MemReserved != wantReserved || admitReserved != wantReserved {
		t.Fatalf("reserved: facts=%d admit=%d, want %d", f.MemReserved, admitReserved, wantReserved)
	}
	if f.Room != wantRoom || f.Sandboxes != 2 || admitCount != 2 {
		t.Fatalf("room/sandboxes: facts=(%d,%d) admitCount=%d, want (%d,2)", f.Room, f.Sandboxes, admitCount, wantRoom)
	}

	tooBig := &Manifest{
		Schema: 1, ID: "overcom2", Name: "overcommit", CreatedAt: now,
		Limits: Limits{MemoryMax: wantRoom + (1 << 20)},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	var pe *proto.Error
	if err := admitSandbox(tooBig); !errors.As(err, &pe) || pe.Code != "no_room" {
		t.Fatalf("admitSandbox(Room+1MiB) = %v, want no_room", err)
	}
}
