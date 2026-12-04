package host

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

func TestFactsSnapshotAndDrainAndBattery(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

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

func TestFactsCPUPressureFallsBackToLoadAvg(t *testing.T) {
	setupAdmitTestEnv(t, 4<<30, []wall.Probe{
		{Driver: "process", Level: wall.Process, OK: true},
	})
	fakeProc := t.TempDir()
	if err := os.WriteFile(filepath.Join(fakeProc, "meminfo"), []byte("MemTotal:        8388608 kB\nMemAvailable:    6291456 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeProc, "loadavg"), []byte("1.75 0.90 0.45 1/123 456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	origProc := procRoot
	procRoot = fakeProc
	t.Cleanup(func() { procRoot = origProc })

	f := Facts()
	if f.PressureCPU != 1.75 {
		t.Fatalf("PressureCPU without PSI = %v, want 1.75 from /proc/loadavg", f.PressureCPU)
	}
	if f.BootID != BootID() {
		t.Fatalf("BootID = %q, want %q", f.BootID, BootID())
	}

	// Once /proc/pressure/cpu exists, PSI some avg10 takes precedence.
	if err := os.MkdirAll(filepath.Join(fakeProc, "pressure"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeProc, "pressure", "cpu"), []byte("some avg10=12.50 avg60=3.00 avg300=1.00 total=999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f = Facts()
	if f.PressureCPU != 12.50 {
		t.Fatalf("PressureCPU with PSI = %v, want 12.50", f.PressureCPU)
	}
}

func TestFactsAndAdmissionShareRoomAndSandboxCount(t *testing.T) {
	const hostLimit int64 = 4 << 30
	setupAdmitTestEnv(t, hostLimit, []wall.Probe{
		{Driver: "cloud-hypervisor", Level: wall.MicroVM, OK: true},
	})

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

	// Exited-but-open walled sessions (socket alive, or systemd unit still
	// open for resume) must NOT reserve room or increment Sandboxes.
	listenFakeSessionSocket(t, "exitsock")
	saveAdmitRawManifest(t, &Manifest{
		Schema: 1, ID: "exitsock", Name: "exited-sock", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateExited, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	saveAdmitRawManifest(t, &Manifest{
		Schema: 1, ID: "exitunit", Name: "exited-unit", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30},
		Run:    Runtime{BootID: boot, Unit: unitFor("exitunit")},
		Status: Status{State: StateExited, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Errored, stopped, and lost walled sessions must NOT reserve room.
	saveAdmitRawManifest(t, &Manifest{
		Schema: 1, ID: "errunit2", Name: "errored-unit", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30},
		Run:    Runtime{BootID: boot, Unit: unitFor("errunit2")},
		Status: Status{State: StateErrored, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	saveAdmitRawManifest(t, &Manifest{
		Schema: 1, ID: "stopped2", Name: "stopped", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateStopped, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	saveAdmitRawManifest(t, &Manifest{
		Schema: 1, ID: "lostone2", Name: "lost", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateLost, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Running walled session (live socket, no systemd unit): counts (+1 GiB).
	listenFakeSessionSocket(t, "runsock2")
	saveAdmitRawManifest(t, &Manifest{
		Schema: 1, ID: "runsock2", Name: "running-sock", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Running walled session (live systemd unit): counts (+512 MiB).
	saveAdmitRawManifest(t, &Manifest{
		Schema: 1, ID: "rununit2", Name: "running-unit", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 512 << 20},
		Run:    Runtime{BootID: boot, Unit: unitFor("rununit2")},
		Status: Status{State: StateIdle, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Recently-starting walled session (no unit/socket yet): counts (+512 MiB).
	saveAdmitRawManifest(t, &Manifest{
		Schema: 1, ID: "startnew", Name: "starting-new", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 512 << 20, Declared: 512 << 20},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateStarting, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Stale starting session (> 2m ago, no unit/socket): must NOT count.
	stale := now.Add(-5 * time.Minute)
	saveAdmitRawManifest(t, &Manifest{
		Schema: 1, ID: "startold", Name: "starting-stale", CreatedAt: stale, UpdatedAt: stale,
		Limits: Limits{MemoryMax: 2 << 30, Declared: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateStarting, Since: stale},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Child session sharing a sandbox (SandboxOf) must NOT count.
	listenFakeSessionSocket(t, "childsb2")
	saveAdmitRawManifest(t, &Manifest{
		Schema: 1, ID: "childsb2", Name: "child", SandboxOf: "runsock2", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Old-boot session must NOT count.
	if boot != "" {
		saveAdmitRawManifest(t, &Manifest{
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
	// Reproduces host-a: 2.8 GiB session cap with one exited-but-open walled
	// session holding a 2.8 GiB cap and a live unit/socket kept for resume.
	const cap28GiB int64 = 2979004416
	setupAdmitTestEnv(t, cap28GiB, []wall.Probe{
		{Driver: "cloud-hypervisor", Level: wall.MicroVM, OK: true},
	})

	keptUnit := brand.Name + "-s-kept2222.service"
	origUnitExists := unitCgroupExists
	unitCgroupExists = func(unit string) bool { return unit == keptUnit }
	t.Cleanup(func() { unitCgroupExists = origUnitExists })

	now := time.Now().UTC()
	listenFakeSessionSocket(t, "kept2222")
	saveAdmitTestManifest(t, &Manifest{
		Schema: 1, ID: "kept2222", Name: "repo-ok", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: cap28GiB},
		Run:    Runtime{BootID: BootID(), Unit: keptUnit},
		Status: Status{State: StateExited, Since: now, Source: "guest", Claimed: true},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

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
	const hostLimit int64 = 4 << 30
	setupAdmitTestEnv(t, hostLimit, []wall.Probe{
		{Driver: "process", Level: wall.Process, OK: true},
	})

	unit133 := brand.Name + "-s-oscu2222.service"
	unitDead := brand.Name + "-s-deaderr2.service"
	origUnitExists := unitCgroupExists
	unitCgroupExists = func(unit string) bool { return unit == unit133 || unit == unitDead }
	t.Cleanup(func() { unitCgroupExists = origUnitExists })

	now := time.Now().UTC()
	boot := BootID()

	// Live sandbox with OSC 133 error on a systemd unit: counts (+1 GiB).
	saveAdmitTestManifest(t, &Manifest{
		Schema: 1, ID: "oscu2222", Name: "shell-err", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Run:    Runtime{BootID: boot, Unit: unit133},
		Status: Status{State: StateErrored, Source: api.SourceOSC133, Reason: "exit 1", Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Live sandbox with OSC 7501 error on a non-systemd live socket: counts (+1 GiB).
	listenFakeSessionSocket(t, "oscs2222")
	saveAdmitTestManifest(t, &Manifest{
		Schema: 1, ID: "oscs2222", Name: "prog-err", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateErrored, Source: api.SourceOSC7501, Reason: "build failed", Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Actually ended sandbox (process exit error): must NOT reserve room.
	saveAdmitTestManifest(t, &Manifest{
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
