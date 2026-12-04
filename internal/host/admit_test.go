package host

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

func setupAdmitTestEnv(t *testing.T, limit int64, probes []wall.Probe) {
	t.Helper()
	home := t.TempDir()
	rtDir := testhome.TempDir(t, "ss-admit")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", rtDir)

	if len(probes) > 0 {
		if err := wall.WriteCache(paths.WallProbes(), BootID(), version.Version, probes); err != nil {
			t.Fatalf("WriteCache: %v", err)
		}
	}
	origLimit := admitMemoryLimit
	admitMemoryLimit = func() int64 { return limit }
	t.Cleanup(func() { admitMemoryLimit = origLimit })
}

func saveAdmitTestManifest(t *testing.T, m *Manifest) {
	t.Helper()
	if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
		t.Fatal(err)
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
}

func saveAdmitRawManifest(t *testing.T, m *Manifest) {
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

func TestAdmitRefusalsBusyRuntimeLevelNoRoomAndNeedMemory(t *testing.T) {
	const limit int64 = 2 << 30
	setupAdmitTestEnv(t, limit, []wall.Probe{
		{Driver: "process", Level: wall.Process, OK: true},
	})

	// 1. busy: holding place.lock beyond placeLockWait returns busy.
	origWait := placeLockWait
	placeLockWait = 80 * time.Millisecond
	t.Cleanup(func() { placeLockWait = origWait })

	if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
		t.Fatal(err)
	}
	lf, err := os.OpenFile(paths.PlaceLock(), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(lf.Fd()), unix.LOCK_EX); err != nil {
		lf.Close()
		t.Fatal(err)
	}
	var pe *proto.Error
	err = admitSandbox(&Manifest{
		Schema: 1, ID: "busy2222", Name: "busy-box",
		Limits: Limits{MemoryMax: 512 << 20},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	_ = unix.Flock(int(lf.Fd()), unix.LOCK_UN)
	_ = lf.Close()
	if !errors.As(err, &pe) || pe.Code != "busy" {
		t.Fatalf("admitSandbox while lock held = %v, want busy", err)
	}

	// 2. runtime_missing: digest absent from artefacts/sha256 fails with fresh facts.
	digestHex := strings.Repeat("a", 64)
	err = admitSandboxWith(&Manifest{
		Schema: 1, ID: "rtmiss22", Name: "rt-box",
		Limits: Limits{MemoryMax: 512 << 20},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}, admitOptions{
		Verb:  "new",
		Count: 1,
		Need:  &api.Need{Runtime: []string{"sha256:" + digestHex}},
	})
	if !errors.As(err, &pe) || pe.Code != api.CodeRuntimeMissing {
		t.Fatalf("admitSandboxWith missing runtime = %v, want runtime_missing", err)
	}
	var wrap struct {
		Facts *api.HostFacts `json:"facts"`
	}
	if uerr := json.Unmarshal(pe.Data, &wrap); uerr != nil || wrap.Facts == nil || wrap.Facts.Room != limit {
		t.Fatalf("runtime_missing fresh facts = %+v (err=%v), want Room=%d", wrap.Facts, uerr, limit)
	}

	// Creating the artefact file satisfies the runtime check.
	if err := paths.EnsurePrivateDir(paths.ArtefactsSHA256Dir()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.ArtefactFile(digestHex), []byte("stub-runtime"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. level_below: requesting microvm on a process-only host refuses with fresh facts.
	err = admitSandboxWith(&Manifest{
		Schema: 1, ID: "lvlbel22", Name: "lvl-box",
		Limits: Limits{MemoryMax: 512 << 20},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}, admitOptions{
		Verb:  "new",
		Count: 1,
		Need:  &api.Need{MinLevel: api.LevelMicroVM, Runtime: []string{digestHex}},
	})
	if !errors.As(err, &pe) || pe.Code != api.CodeLevelBelow {
		t.Fatalf("admitSandboxWith level below = %v, want level_below", err)
	}
	wrap.Facts = nil
	if uerr := json.Unmarshal(pe.Data, &wrap); uerr != nil || wrap.Facts == nil || wrap.Facts.Level != api.LevelProcess {
		t.Fatalf("level_below fresh facts = %+v (err=%v), want Level=process", wrap.Facts, uerr)
	}

	// 4. Need.Memory smaller than the sandbox's own size still counts the sandbox size.
	err = admitSandboxWith(&Manifest{
		Schema: 1, ID: "noshrk22", Name: "big-box",
		Limits: Limits{MemoryMax: 3 << 30},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}, admitOptions{
		Verb:  "new",
		Count: 1,
		Need:  &api.Need{Memory: 512 << 20, MinLevel: api.LevelProcess, Runtime: []string{digestHex}},
	})
	if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
		t.Fatalf("admitSandboxWith small Need.Memory = %v, want no_room", err)
	}
	var nr api.NoRoomData
	if uerr := json.Unmarshal(pe.Data, &nr); uerr != nil {
		t.Fatalf("unmarshal NoRoomData: %v", uerr)
	}
	if nr.Needed != 3<<30 || nr.Avail != limit {
		t.Fatalf("NoRoomData = %+v, want Needed=3GiB Avail=%d", nr, limit)
	}
	if nr.Facts == nil || nr.Facts.Room != limit || nr.Facts.MemForSessions != limit || nr.Facts.BootID != BootID() {
		t.Fatalf("NoRoomData.Facts = %+v, want Room=%d MemForSessions=%d BootID=%q", nr.Facts, limit, limit, BootID())
	}

	// 5. Microvm overhead is accounted for both on manifest size and Need.Memory.
	vm := &Manifest{
		Schema: 1, ID: "vmneed22", Name: "vm-box",
		Limits: Limits{MemoryMax: 1 << 30},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
	}
	if got := sandboxAdmissionMemory(vm, &api.Need{Memory: 2 << 30}); got != sandbox.MicroVMUnitMemoryMax(2<<30) {
		t.Fatalf("sandboxAdmissionMemory(vm, 2GiB) = %d, want %d", got, sandbox.MicroVMUnitMemoryMax(2<<30))
	}
}

func TestAdmitCountsUnresponsiveUnitAndExcludesOldBootEndedAndChild(t *testing.T) {
	const limit int64 = 2 << 30
	setupAdmitTestEnv(t, limit, []wall.Probe{
		{Driver: "process", Level: wall.Process, OK: true},
	})

	deadSockUnit := brand.Name + "-s-nosock22.service"
	endedUnit := brand.Name + "-s-ended222.service"
	oldBootUnit := brand.Name + "-s-oldbt222.service"
	origUnit := unitCgroupExists
	unitCgroupExists = func(unit string) bool {
		return unit == deadSockUnit || unit == endedUnit || unit == oldBootUnit
	}
	t.Cleanup(func() { unitCgroupExists = origUnit })

	now := time.Now().UTC()
	boot := BootID()

	// Unit whose cgroup exists but whose Unix socket does not exist/answer STILL counts (+1.5 GiB).
	saveAdmitTestManifest(t, &Manifest{
		Schema: 1, ID: "nosock22", Name: "unresponsive-unit", CreatedAt: now,
		Limits: Limits{MemoryMax: 1536 << 20, Declared: 1536 << 20},
		Run:    Runtime{BootID: boot, Unit: deadSockUnit, Socket: paths.Socket("nosock22")},
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	// Ended unit does NOT count.
	saveAdmitTestManifest(t, &Manifest{
		Schema: 1, ID: "ended222", Name: "ended-unit", CreatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30, Declared: 2 << 30},
		Run:    Runtime{BootID: boot, Unit: endedUnit},
		Status: Status{State: StateExited, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	// Another boot does NOT count.
	if boot != "" {
		saveAdmitTestManifest(t, &Manifest{
			Schema: 1, ID: "oldbt222", Name: "old-boot", CreatedAt: now,
			Limits: Limits{MemoryMax: 2 << 30, Declared: 2 << 30},
			Run:    Runtime{BootID: "previous-boot-id", Unit: oldBootUnit},
			Status: Status{State: StateWorking, Since: now},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		})
	}
	// Shell session of a sandbox (SandboxOf) adds nothing.
	listenFakeSessionSocket(t, "shellin2")
	saveAdmitTestManifest(t, &Manifest{
		Schema: 1, ID: "shellin2", Name: "shell-in", SandboxOf: "nosock22", CreatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30, Declared: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	f := Facts()
	if f.MemReserved != 1536<<20 || f.Room != 512<<20 || f.Sandboxes != 1 {
		t.Fatalf("Facts = (reserved=%d room=%d sandboxes=%d), want (1536MiB, 512MiB, 1)",
			f.MemReserved, f.Room, f.Sandboxes)
	}
	// 1 GiB cannot fit in remaining 512 MiB; 512 MiB fits.
	var pe *proto.Error
	if err := admitSandbox(&Manifest{
		Schema: 1, ID: "big22222", Name: "too-big",
		Limits: Limits{MemoryMax: 1 << 30},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}); !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
		t.Fatalf("admit 1GiB = %v, want no_room", err)
	}
	if err := admitSandbox(&Manifest{
		Schema: 1, ID: "fit22222", Name: "fits",
		Limits: Limits{MemoryMax: 512 << 20},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}); err != nil {
		t.Fatalf("admit 512MiB = %v, want nil", err)
	}
}

func TestAdmitSandboxNoRoomAndDraining(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))

	origLimit := admitMemoryLimit
	admitMemoryLimit = func() int64 { return 3 << 30 } // 3 GiB room
	t.Cleanup(func() { admitMemoryLimit = origLimit })

	now := time.Now().UTC()
	boot := BootID()

	// Helper to write a manifest directly.
	saveM := func(m *Manifest) {
		t.Helper()
		if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
			t.Fatal(err)
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
	}

	// Active starting walled session (1 GiB): counts.
	saveM(&Manifest{
		Schema: 1, ID: "live2345", Name: "live", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30, Declared: 1 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateStarting, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	// Child session sharing sandbox (SandboxOf): must NOT count.
	saveM(&Manifest{
		Schema: 1, ID: "chld2345", Name: "live-sh", SandboxOf: "live2345", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30, Declared: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateStarting, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	// Old boot session: must NOT count.
	if boot != "" {
		saveM(&Manifest{
			Schema: 1, ID: "oldb2345", Name: "old", CreatedAt: now, UpdatedAt: now,
			Limits: Limits{MemoryMax: 2 << 30, Declared: 2 << 30},
			Run:    Runtime{BootID: "different-boot-id"},
			Status: Status{State: StateStarting, Since: now},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		})
	}
	// Stopped session: must NOT count.
	saveM(&Manifest{
		Schema: 1, ID: "stop2345", Name: "stopped", CreatedAt: now, UpdatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30, Declared: 2 << 30},
		Run:    Runtime{BootID: boot},
		Status: Status{State: StateStopped, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})

	// Child 1 (1 GiB) fits (1 + 1 = 2 <= 3 GiB).
	c1 := &Manifest{
		Schema: 1, ID: "forka345", Name: "f-1", CreatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := admitSandbox(c1); err != nil {
		t.Fatalf("admit c1: %v", err)
	}
	if c1.Limits.Declared != 1<<30 {
		t.Fatalf("c1.Limits.Declared = %d, want %d", c1.Limits.Declared, 1<<30)
	}

	// Child 2 (microvm 1 GiB) needs 1 GiB + VMM reserve (> 1 GiB), so 2 + 1.13 > 3 -> no_room!
	c2 := &Manifest{
		Schema: 1, ID: "forkb345", Name: "f-2", CreatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
	}
	err := admitSandbox(c2)
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "no_room" {
		t.Fatalf("admit microvm c2 err = %v, want no_room", err)
	}

	// Process child 2 (1 GiB) fits exactly (2 + 1 = 3 <= 3 GiB).
	c2p := &Manifest{
		Schema: 1, ID: "forkc345", Name: "f-2p", CreatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := admitSandbox(c2p); err != nil {
		t.Fatalf("admit c2p: %v", err)
	}

	// Child 3 (1 GiB) exceeds 3 GiB -> no_room.
	c3 := &Manifest{
		Schema: 1, ID: "forkd345", Name: "f-3", CreatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	err = admitSandbox(c3)
	if !errors.As(err, &pe) || pe.Code != "no_room" {
		t.Fatalf("admit c3 err = %v, want no_room", err)
	}

	// Drain mark refuses admission with draining.
	admitMemoryLimit = func() int64 { return 64 << 30 }
	unlock, lerr := lockPlace()
	if lerr != nil {
		t.Fatal(lerr)
	}
	if werr := writeDrainMark("maintenance"); werr != nil {
		unlock()
		t.Fatal(werr)
	}
	unlock()
	c4 := &Manifest{
		Schema: 1, ID: "forke345", Name: "f-4", CreatedAt: now,
		Limits: Limits{MemoryMax: 1 << 30},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	err = admitSandbox(c4)
	if !errors.As(err, &pe) || pe.Code != "draining" {
		t.Fatalf("admit while draining err = %v, want draining", err)
	}

	// Default on an empty 4 GB host (2.8 GiB ceiling < 4 GiB agent default):
	// unset/auto fits the host ceiling, a second default on the full host is
	// refused with no_room (no shrinking to remaining room), explicit 4 GiB is
	// refused with no_room, and a default microVM accounts for VMM overhead.
	t.Run("default_below_agent_size", func(t *testing.T) {
		const smallHostCap int64 = 2841 << 20 // ~2.774 GiB on a 3.8 GiB host
		setupAdmitTestEnv(t, smallHostCap, []wall.Probe{
			{Driver: "process", Level: wall.Process, OK: true},
			{Driver: chv.DriverName, Level: wall.MicroVM, OK: true},
		})
		explicit4G := &Manifest{
			Schema: 1, ID: "smex2345", Name: "explicit-4g", CreatedAt: now,
			Agent:  AgentInfo{Kind: "shell"},
			Limits: resolveSessionLimits(4<<30, 0, 0, "shell", true),
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		if err := admitSandbox(explicit4G); !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
			t.Fatalf("explicit 4 GiB on 2.8 GiB host = %v, want no_room", err)
		}
		firstDefault := &Manifest{
			Schema: 1, ID: "smda2345", Name: "default-1", CreatedAt: now,
			Agent:  AgentInfo{Kind: "shell"},
			Limits: resolveSessionLimits(0, 0, 0, "shell", true),
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		if err := admitSandbox(firstDefault); err != nil {
			t.Fatalf("first default session on empty 2.8 GiB host: %v", err)
		}
		if firstDefault.Limits.Declared != smallHostCap {
			t.Fatalf("firstDefault.Limits.Declared = %d, want %d", firstDefault.Limits.Declared, smallHostCap)
		}
		secondDefault := &Manifest{
			Schema: 1, ID: "smdb2345", Name: "default-2", CreatedAt: now,
			Agent:  AgentInfo{Kind: "shell"},
			Limits: resolveSessionLimits(0, 0, 0, "shell", true),
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		if err := admitSandbox(secondDefault); !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
			t.Fatalf("second default session on full 2.8 GiB host = %v, want no_room", err)
		}

		// Empty 2.8 GiB microVM host: default guest memory fits with VMM reserve.
		setupAdmitTestEnv(t, smallHostCap, []wall.Probe{
			{Driver: chv.DriverName, Level: wall.MicroVM, OK: true},
		})
		firstMicroVM := &Manifest{
			Schema: 1, ID: "smvm2345", Name: "default-vm", CreatedAt: now,
			Agent:  AgentInfo{Kind: "shell"},
			Limits: resolveSessionLimitsForWall(0, 0, 0, "shell", true, true, false),
			Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
		}
		if err := admitSandbox(firstMicroVM); err != nil {
			t.Fatalf("first default microvm on empty 2.8 GiB host: %v", err)
		}
		if firstMicroVM.Limits.Declared > smallHostCap {
			t.Fatalf("firstMicroVM.Limits.Declared = %d > ceiling %d", firstMicroVM.Limits.Declared, smallHostCap)
		}
	})
}
