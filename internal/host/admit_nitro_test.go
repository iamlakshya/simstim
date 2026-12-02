package host

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
)

func setupNitroAdmitEnv(t *testing.T, st nitroAdmitState, memLimit int64) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	origNitro := readNitroAdmitState
	origMem := admitMemoryLimit
	origUnit := unitCgroupExists
	t.Cleanup(func() {
		readNitroAdmitState = origNitro
		admitMemoryLimit = origMem
		unitCgroupExists = origUnit
	})
	readNitroAdmitState = func() nitroAdmitState { return st }
	admitMemoryLimit = func() int64 { return memLimit }
	unitCgroupExists = func(unit string) bool { return unit != "" }
}

func makeNitroManifest(id, name string, cpus int, memBytes int64, withAgents bool) *Manifest {
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   name,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    "/work",
		Limits: Limits{CPUs: cpus, MemoryMax: memBytes},
		Image:  &ManifestImage{Ref: "default", Digest: "sha256:" + strings.Repeat("a", 64)},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: nitro.DriverName},
	}
	if withAgents {
		m.Agents = "sha256:" + strings.Repeat("b", 64)
	}
	return m
}

func TestNitroAdmissionVCPUSlotAndPoolLimits(t *testing.T) {
	t.Run("admits within 5x vCPU, slot and pool budgets", func(t *testing.T) {
		setupNitroAdmitEnv(t, nitroAdmitState{
			HostCPUs: 4, // 5x = 20 vCPUs
			Sysfs: nitro.SysfsInfo{
				HasPCIeSlots:     true,
				PCIeSlots:        16,
				HasMemPool:       true,
				MemPoolBytes:     8 << 30,
				MemPoolFreeBytes: 8 << 30,
			},
		}, 16<<30)

		m1 := makeNitroManifest("nit00001", "first", 8, 1<<30, true)
		if err := admitSandbox(m1); err != nil {
			t.Fatalf("admitSandbox(m1): %v", err)
		}
		// Second sandbox fits: 8+8=16 <= 20 vCPUs, 6+6=12 <= 16 slots, ~2.25 GiB <= 8 GiB.
		m2 := makeNitroManifest("nit00002", "second", 8, 1<<30, true)
		if err := admitSandbox(m2); err != nil {
			t.Fatalf("admitSandbox(m2): %v", err)
		}
	})

	t.Run("refuses with no_room past 5x instance vCPU budget", func(t *testing.T) {
		setupNitroAdmitEnv(t, nitroAdmitState{
			HostCPUs: 2, // 5x = 10 vCPUs
			Sysfs: nitro.SysfsInfo{
				HasPCIeSlots: true,
				PCIeSlots:    32,
			},
		}, 16<<30)

		m1 := makeNitroManifest("nitvcp01", "one", 8, 512<<20, false)
		m1.Run.Unit = UnitName(m1.ID)
		if err := admitSandbox(m1); err != nil {
			t.Fatalf("admitSandbox(m1): %v", err)
		}
		m2 := makeNitroManifest("nitvcp02", "two", 4, 512<<20, false)
		err := admitSandbox(m2)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
			t.Fatalf("vCPU budget err = %v, want no_room", err)
		}
		if !strings.Contains(pe.Message, "vCPU budget") || pe.Hint == "" {
			t.Errorf("vCPU budget error = %+v", pe)
		}
	})

	t.Run("refuses with no_room past PCIe slot budget", func(t *testing.T) {
		setupNitroAdmitEnv(t, nitroAdmitState{
			HostCPUs: 8,
			Sysfs: nitro.SysfsInfo{
				HasPCIeSlots: true,
				PCIeSlots:    10, // one 6-slot sandbox leaves 4 slots; second needs 6
			},
		}, 16<<30)

		m1 := makeNitroManifest("nitslt01", "one", 2, 512<<20, true)
		m1.Run.Unit = UnitName(m1.ID)
		if err := admitSandbox(m1); err != nil {
			t.Fatalf("admitSandbox(m1): %v", err)
		}
		m2 := makeNitroManifest("nitslt02", "two", 2, 512<<20, true)
		err := admitSandbox(m2)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
			t.Fatalf("slot budget err = %v, want no_room", err)
		}
		if !strings.Contains(pe.Message, "PCIe slot budget") || !strings.Contains(pe.Hint, "--nitro-slots 16") {
			t.Errorf("slot budget error = %+v, want --nitro-slots 16 hint", pe)
		}
	})

	t.Run("refuses with no_room past Nitro memory pool including VMM overhead", func(t *testing.T) {
		// 1 GiB pool cannot hold a 1 GiB guest plus VMM overhead (~1.13 GiB).
		setupNitroAdmitEnv(t, nitroAdmitState{
			HostCPUs: 8,
			Sysfs: nitro.SysfsInfo{
				HasPCIeSlots:     true,
				PCIeSlots:        16,
				HasMemPool:       true,
				MemPoolBytes:     1 << 30,
				MemPoolFreeBytes: 1 << 30,
			},
		}, 16<<30)

		m := makeNitroManifest("nitmem01", "big", 2, 1<<30, false)
		err := admitSandbox(m)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
			t.Fatalf("pool memory err = %v, want no_room", err)
		}
		if !strings.Contains(pe.Message, "Nitro memory pool") || !strings.Contains(pe.Message, "no balloon") {
			t.Errorf("pool memory message = %q", pe.Message)
		}
		var data api.NoRoomData
		if err := json.Unmarshal(pe.Data, &data); err != nil || !data.MicroVM || data.Needed != sandbox.MicroVMUnitMemoryMax(1<<30) {
			t.Errorf("pool memory NoRoomData = %+v (err=%v)", data, err)
		}
	})

	t.Run("accounts for starting Nitro reservations before kernel donation", func(t *testing.T) {
		setupNitroAdmitEnv(t, nitroAdmitState{
			HostCPUs: 8,
			Sysfs: nitro.SysfsInfo{
				HasPCIeSlots:     true,
				PCIeSlots:        32,
				HasMemPool:       true,
				MemPoolBytes:     2 << 30,
				MemPoolFreeBytes: 2 << 30,
			},
		}, 16<<30)

		// m1 is admitted and still StateStarting with no unit cgroup yet.
		m1 := makeNitroManifest("nitstr01", "starting-one", 2, 1<<30, false)
		if err := admitSandbox(m1); err != nil {
			t.Fatalf("admitSandbox(m1): %v", err)
		}
		// m2 also wants ~1.13 GiB -> total ~2.26 GiB > 2 GiB pool -> refused.
		m2 := makeNitroManifest("nitstr02", "second", 2, 1<<30, false)
		err := admitSandbox(m2)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
			t.Fatalf("starting pool race err = %v, want no_room", err)
		}
	})

	t.Run("non-Nitro microvm ignores Nitro sysfs limits", func(t *testing.T) {
		setupNitroAdmitEnv(t, nitroAdmitState{
			HostCPUs: 1,
			Sysfs: nitro.SysfsInfo{
				HasPCIeSlots:     true,
				PCIeSlots:        1,
				HasMemPool:       true,
				MemPoolBytes:     64 << 20,
				MemPoolFreeBytes: 64 << 20,
			},
		}, 8<<30)

		mCHV := &Manifest{
			Schema: 1,
			ID:     "chv00001",
			Name:   "chv-ok",
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Cwd:    "/work",
			Limits: Limits{CPUs: 8, MemoryMax: 1 << 30},
			Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
		}
		if err := admitSandbox(mCHV); err != nil {
			t.Fatalf("admitSandbox(chv) unexpectedly blocked by Nitro limits: %v", err)
		}
	})

	t.Run("sandboxDeclaredMemory rounds Nitro odd MiB up to 2 MiB step", func(t *testing.T) {
		m := makeNitroManifest("nitstep1", "odd", 2, 65<<20, false)
		if got, want := sandboxDeclaredMemory(m), sandbox.MicroVMUnitMemoryMax(66<<20); got != want {
			t.Fatalf("sandboxDeclaredMemory(65 MiB nitro) = %d, want %d", got, want)
		}
		// Confirm countsTowardAdmission timestamp handling stays clean.
		m.Run.BootID = BootID()
		m.Status = Status{State: StateStarting, Since: time.Now().UTC()}
		if !countsTowardAdmission(m, m.Run.BootID, time.Now().UTC()) {
			t.Fatal("expected starting Nitro manifest to count toward admission")
		}
	})
}
