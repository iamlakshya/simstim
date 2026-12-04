package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

func setupAdmitTestEnv(t *testing.T, limit int64, probes []wall.Probe) {
	t.Helper()
	home := t.TempDir()
	rtDir, err := os.MkdirTemp("", "ss-admit-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rtDir) })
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
		Schema: 1, ID: "busy0001", Name: "busy-box",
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
		Schema: 1, ID: "rtmiss01", Name: "rt-box",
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
		Schema: 1, ID: "lvlbel01", Name: "lvl-box",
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
		Schema: 1, ID: "noshrk01", Name: "big-box",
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
		Schema: 1, ID: "vmneed01", Name: "vm-box",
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
	saveM := func(m *Manifest) {
		t.Helper()
		if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
			t.Fatal(err)
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
	}

	// Unit whose cgroup exists but whose Unix socket does not exist/answer STILL counts (+1.5 GiB).
	saveM(&Manifest{
		Schema: 1, ID: "nosock22", Name: "unresponsive-unit", CreatedAt: now,
		Limits: Limits{MemoryMax: 1536 << 20, Declared: 1536 << 20},
		Run:    Runtime{BootID: boot, Unit: deadSockUnit, Socket: paths.Socket("nosock22")},
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	// Ended unit does NOT count.
	saveM(&Manifest{
		Schema: 1, ID: "ended222", Name: "ended-unit", CreatedAt: now,
		Limits: Limits{MemoryMax: 2 << 30, Declared: 2 << 30},
		Run:    Runtime{BootID: boot, Unit: endedUnit},
		Status: Status{State: StateExited, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	})
	// Another boot does NOT count.
	if boot != "" {
		saveM(&Manifest{
			Schema: 1, ID: "oldbt222", Name: "old-boot", CreatedAt: now,
			Limits: Limits{MemoryMax: 2 << 30, Declared: 2 << 30},
			Run:    Runtime{BootID: "previous-boot-id", Unit: oldBootUnit},
			Status: Status{State: StateWorking, Since: now},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		})
	}
	// Shell session of a sandbox (SandboxOf) adds nothing.
	listenFakeSessionSocket(t, "shellin2")
	saveM(&Manifest{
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

func TestResolveSessionLimitsNoShrinkForSandboxesKeeps0024ForUnwalled(t *testing.T) {
	fakeProc := t.TempDir()
	// 4 GiB host -> DefaultMemoryMax() = 2.9 GiB (< 4 GiB and < 8 GiB).
	if err := os.WriteFile(filepath.Join(fakeProc, "meminfo"), []byte("MemTotal:        4194304 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	origProc := procRoot
	procRoot = fakeProc
	t.Cleanup(func() { procRoot = origProc })

	hostDefault := DefaultMemoryMax()
	if hostDefault <= 0 || hostDefault >= 4<<30 {
		t.Fatalf("DefaultMemoryMax = %d, want between 0 and 4GiB", hostDefault)
	}

	// Unwalled session keeps decision 0024: oversized cap is lowered to host limit.
	unwalled := resolveSessionLimits(8<<30, 0, 0, "claude", false)
	if unwalled.MemoryMax != hostDefault {
		t.Errorf("unwalled 8GiB MemoryMax = %d, want lowered to %d", unwalled.MemoryMax, hostDefault)
	}

	// Walled sandbox keeps decision 0042: explicit size is never lowered.
	walledExplicit := resolveSessionLimits(8<<30, 0, 0, "claude", true)
	if walledExplicit.MemoryMax != 8<<30 {
		t.Errorf("walled 8GiB MemoryMax = %d, want 8GiB (unshrunk)", walledExplicit.MemoryMax)
	}

	// Walled sandbox with omitted size keeps agent default (4 GiB), never lowered.
	walledDefault := resolveSessionLimits(0, 0, 0, "claude", true)
	if walledDefault.MemoryMax != 4<<30 {
		t.Errorf("walled default MemoryMax = %d, want 4GiB (unshrunk)", walledDefault.MemoryMax)
	}
}

func TestNewResumeAndRestoreGoThroughAdmission(t *testing.T) {
	const limit int64 = 1 << 30 // 1 GiB total room
	setupAdmitTestEnv(t, limit, []wall.Probe{
		{Driver: "process", Level: wall.Process, OK: true},
	})

	// Stub supervisor start so New/Resume/Restore exercise admission without
	// launching real child processes.
	origSup := startSupervisor
	startSupervisor = func(m *Manifest) error {
		m.Status = Status{State: StateIdle, Since: time.Now().UTC()}
		return m.Save()
	}
	t.Cleanup(func() { startSupervisor = origSup })

	// Avoid waiting 25s in waitStarted when no real socket runs: simulate a live socket.
	var liveUnits = map[string]bool{}
	origUnit := unitCgroupExists
	unitCgroupExists = func(unit string) bool { return liveUnits[unit] }
	t.Cleanup(func() { unitCgroupExists = origUnit })

	// 1. New (plain walled) refuses oversized request with no_room + fresh facts (never shrinks).
	_, err := New(NewArgs{
		Name:      "oversized",
		Wall:      "plain",
		Cwd:       t.TempDir(),
		Argv:      []string{"/bin/sh", "-c", "sleep 10"},
		MemoryMax: 2 << 30,
	})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
		t.Fatalf("New(2GiB on 1GiB host) = %v, want no_room", err)
	}
	var nr api.NoRoomData
	if uerr := json.Unmarshal(pe.Data, &nr); uerr != nil || nr.Facts == nil || nr.Needed != 2<<30 {
		t.Fatalf("New no_room data = %+v (err=%v), want Needed=2GiB with fresh Facts", nr, uerr)
	}

	// 2. DeferStart also rejects missing runtime or oversized request before staging.
	_, err = New(NewArgs{
		Name:       "defer-missing-rt",
		Wall:       "plain",
		Cwd:        t.TempDir(),
		Argv:       []string{"/bin/sh"},
		MemoryMax:  512 << 20,
		DeferStart: true,
		Need:       &api.Need{Runtime: []string{strings.Repeat("b", 64)}},
	})
	if !errors.As(err, &pe) || pe.Code != api.CodeRuntimeMissing {
		t.Fatalf("New(DeferStart, missing runtime) = %v, want runtime_missing", err)
	}

	// 3. Starting a 1 GiB sandbox succeeds and reserves the full 1 GiB.
	var startedIDs []string
	startSupervisor = func(m *Manifest) error {
		u := brand.Name + "-s-" + m.ID + ".service"
		m.Run.Unit = u
		m.Run.AgentPID = os.Getpid()
		m.Status = Status{State: StateWorking, Since: time.Now().UTC()}
		liveUnits[u] = true
		startedIDs = append(startedIDs, m.ID)
		return m.Save()
	}
	info1, err := New(NewArgs{
		Name:      "box-one",
		Wall:      "plain",
		Cwd:       t.TempDir(),
		Argv:      []string{"/bin/sh", "-c", "sleep 10"},
		MemoryMax: 1 << 30,
	})
	if err != nil {
		t.Fatalf("New(1GiB on 1GiB host) = %v, want nil", err)
	}
	m1, err := LoadManifest(info1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if m1.Limits.Declared != 1<<30 {
		t.Fatalf("admitted Declared = %d, want 1GiB", m1.Limits.Declared)
	}

	// 4. Resume of a stopped walled session when room is full returns no_room verbatim (with fresh facts).
	stopped := &Manifest{
		Schema: 1, ID: "stpa2345", Name: "stopped-sb", CreatedAt: time.Now().UTC(),
		Agent:   AgentInfo{Kind: "custom", Argv: []string{"/bin/sh", "-c", "sleep 10"}, Command: []string{"/bin/sh", "-c", "sleep 10"}},
		Cwd:     t.TempDir(),
		Limits:  Limits{MemoryMax: 512 << 20, MemoryAsked: 512 << 20},
		Run:     Runtime{BootID: BootID()},
		Status:  Status{State: StateStopped, Since: time.Now().UTC()},
		Restart: Restart{Policy: "resume", MaxAttempts: 3},
		Wall:    &WallRecord{Level: api.LevelProcess, Driver: "plain"},
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(stopped.ID)); err != nil {
		t.Fatal(err)
	}
	if err := stopped.Save(); err != nil {
		t.Fatal(err)
	}
	_, err = Resume(api.ResumeArgs{ID: stopped.ID})
	if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
		t.Fatalf("Resume while full = %v, want no_room verbatim", err)
	}
	nr = api.NoRoomData{}
	if uerr := json.Unmarshal(pe.Data, &nr); uerr != nil || nr.Facts == nil || nr.Avail != 0 {
		t.Fatalf("Resume no_room data = %+v (err=%v), want Avail=0 with fresh Facts", nr, uerr)
	}

	// 5. Restore at boot: skips non-purge draining, restores what fits, and leaves
	// sessions that do not fit stopped.
	// Clear box-one's unit and simulate two sessions from a previous boot.
	delete(liveUnits, m1.Run.Unit)
	_ = os.RemoveAll(paths.SessionDir(info1.ID))
	_ = os.RemoveAll(paths.SessionDir(stopped.ID))

	if err := writeDrainMark("maintenance"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"rstb2345", "rstc2345"} {
		sm := &Manifest{
			Schema: 1, ID: id, Name: "sess-" + id, CreatedAt: time.Now().UTC(),
			Agent:   AgentInfo{Kind: "custom", Argv: []string{"/bin/sh", "-c", "sleep 10"}, Command: []string{"/bin/sh", "-c", "sleep 10"}},
			Cwd:     t.TempDir(),
			Limits:  Limits{MemoryMax: 1 << 30, MemoryAsked: 1 << 30},
			Run:     Runtime{BootID: "older-boot-id"},
			Status:  Status{State: StateWorking, Since: time.Now().UTC()},
			Restart: Restart{Policy: "resume", MaxAttempts: 3},
			Wall:    &WallRecord{Level: api.LevelProcess, Driver: "plain"},
		}
		if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
			t.Fatal(err)
		}
		if err := sm.Save(); err != nil {
			t.Fatal(err)
		}
	}

	results := Restore(false)
	if len(results) != 2 {
		t.Fatalf("Restore returned %d results: %+v", len(results), results)
	}
	// Sorted by ID: rstb2345 fits (skipping drain), rstc2345 does not fit and becomes stopped.
	if results[0].ID != "rstb2345" || results[0].Action != "restored" {
		t.Fatalf("results[0] = %+v, want rstb2345 restored despite drain mark", results[0])
	}
	if results[1].ID != "rstc2345" || results[1].Action != "stopped" {
		t.Fatalf("results[1] = %+v, want rstc2345 stopped on no_room", results[1])
	}
	m2, err := LoadManifest("rstc2345")
	if err != nil {
		t.Fatal(err)
	}
	if m2.Status.State != StateStopped {
		t.Fatalf("rstc2345 manifest state = %q, want %q", m2.Status.State, StateStopped)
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

// TestAdmitTwoProcessesNeverExceedRoom spawns two OS subprocesses that race to
// admit 512 MiB sandboxes against a shared 1 GiB room under place.lock. Across
// both processes, total admitted declared memory must never exceed the room.
func TestAdmitTwoProcessesNeverExceedRoom(t *testing.T) {
	home := t.TempDir()
	rtDir, err := os.MkdirTemp("", "ss-admit-mp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rtDir) })

	env := append(os.Environ(),
		"GO_WANT_ADMIT_WORKER=1",
		"HOME="+home,
		"XDG_STATE_HOME="+filepath.Join(home, "state"),
		"XDG_DATA_HOME="+filepath.Join(home, "data"),
		"XDG_RUNTIME_DIR="+rtDir,
		"ADMIT_LIMIT_BYTES="+strconv.FormatInt(1<<30, 10),
		"ADMIT_CHUNK_BYTES="+strconv.FormatInt(512<<20, 10),
		"ADMIT_ATTEMPTS=4",
	)

	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", rtDir)
	if err := wall.WriteCache(paths.WallProbes(), BootID(), version.Version, []wall.Probe{
		{Driver: "process", Level: wall.Process, OK: true},
	}); err != nil {
		t.Fatal(err)
	}

	type workerOut struct {
		Admitted      int `json:"admitted"`
		RefusedNoRoom int `json:"refused_no_room"`
		RefusedFacts  int `json:"refused_facts"`
		OtherErrs     int `json:"other_errs"`
	}

	// Start both worker processes concurrently so they contend on place.lock.
	wctx, wcancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer wcancel()
	cmds := make([]*exec.Cmd, 2)
	pipes := make([]*os.File, 2)
	for i := range cmds {
		r, w, perr := os.Pipe()
		if perr != nil {
			t.Fatal(perr)
		}
		cmd := exec.CommandContext(wctx, os.Args[0], "-test.run=^TestAdmitWorkerProcess$")
		cmd.Env = append(slices.Clone(env), fmt.Sprintf("ADMIT_WORKER_ID=w%c", 'a'+i))
		cmd.Stdout = w
		cmd.Stderr = os.Stderr
		if serr := cmd.Start(); serr != nil {
			r.Close()
			w.Close()
			t.Fatalf("start worker %d: %v", i, serr)
		}
		w.Close()
		cmds[i] = cmd
		pipes[i] = r
	}

	var totalAdmitted, totalNoRoom, totalFacts, totalOther int
	for i, cmd := range cmds {
		b, rerr := io.ReadAll(pipes[i])
		pipes[i].Close()
		if rerr != nil {
			t.Fatalf("read worker %d stdout: %v", i, rerr)
		}
		if werr := cmd.Wait(); werr != nil {
			t.Fatalf("worker %d failed: %v (stdout=%q)", i, werr, string(b))
		}
		var out workerOut
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "ADMIT_RESULT:") {
				if uerr := json.Unmarshal([]byte(strings.TrimPrefix(line, "ADMIT_RESULT:")), &out); uerr != nil {
					t.Fatalf("decode worker %d result %q: %v", i, line, uerr)
				}
			}
		}
		totalAdmitted += out.Admitted
		totalNoRoom += out.RefusedNoRoom
		totalFacts += out.RefusedFacts
		totalOther += out.OtherErrs
	}

	if totalOther != 0 {
		t.Fatalf("unexpected non-no_room worker errors: %d", totalOther)
	}
	if totalAdmitted != 2 {
		t.Fatalf("total admitted across 2 processes = %d, want exactly 2 (1 GiB / 512 MiB)", totalAdmitted)
	}
	if totalNoRoom != 6 || totalFacts != 6 {
		t.Fatalf("refusals = %d (with fresh facts=%d), want 6 and 6", totalNoRoom, totalFacts)
	}

	origLimit := admitMemoryLimit
	admitMemoryLimit = func() int64 { return 1 << 30 }
	t.Cleanup(func() { admitMemoryLimit = origLimit })
	f := Facts()
	if f.MemReserved != 1<<30 || f.Room != 0 || f.Sandboxes != 2 {
		t.Fatalf("post-race Facts = (reserved=%d room=%d sandboxes=%d), want (1GiB, 0, 2)",
			f.MemReserved, f.Room, f.Sandboxes)
	}
}

// TestAdmitWorkerProcess is the subprocess helper for TestAdmitTwoProcessesNeverExceedRoom.
func TestAdmitWorkerProcess(t *testing.T) {
	if os.Getenv("GO_WANT_ADMIT_WORKER") != "1" {
		return
	}
	limit, _ := strconv.ParseInt(os.Getenv("ADMIT_LIMIT_BYTES"), 10, 64)
	chunk, _ := strconv.ParseInt(os.Getenv("ADMIT_CHUNK_BYTES"), 10, 64)
	attempts, _ := strconv.Atoi(os.Getenv("ADMIT_ATTEMPTS"))
	wid := os.Getenv("ADMIT_WORKER_ID")

	origLimit := admitMemoryLimit
	admitMemoryLimit = func() int64 { return limit }
	defer func() { admitMemoryLimit = origLimit }()

	var res struct {
		Admitted      int `json:"admitted"`
		RefusedNoRoom int `json:"refused_no_room"`
		RefusedFacts  int `json:"refused_facts"`
		OtherErrs     int `json:"other_errs"`
	}
	for i := range attempts {
		id := fmt.Sprintf("%s22222%d", wid, i+2)
		err := admitSandbox(&Manifest{
			Schema: 1, ID: id, Name: "race-" + id, CreatedAt: time.Now().UTC(),
			Limits: Limits{MemoryMax: chunk, MemoryAsked: chunk},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		})
		if err == nil {
			res.Admitted++
			continue
		}
		var pe *proto.Error
		if errors.As(err, &pe) && pe.Code == api.CodeNoRoom {
			res.RefusedNoRoom++
			var nr api.NoRoomData
			if json.Unmarshal(pe.Data, &nr) == nil && nr.Facts != nil {
				res.RefusedFacts++
			}
			continue
		}
		res.OtherErrs++
	}
	b, _ := json.Marshal(res)
	fmt.Printf("ADMIT_RESULT:%s\n", string(b))
}

func TestRefusedNewLeavesNoOrphanedSessionOrWorktree(t *testing.T) {
	setupAdmitTestEnv(t, 1<<30, []wall.Probe{
		{Driver: "process", Level: wall.Process, OK: true},
	})
	origProbe := probeProcessWall
	probeProcessWall = func(context.Context) (bool, string, string, string) { return true, "0.11.0", "", "" }
	t.Cleanup(func() { probeProcessWall = origProbe })

	rootfsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rootfsDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootfsDir, "bin", "sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	origEnsure := ensureWallRootfs
	ensureWallRootfs = func(context.Context, string) (api.ImageRecord, string, error) {
		return api.ImageRecord{Ref: "default", Digest: "sha256:" + strings.Repeat("a", 64)}, rootfsDir, nil
	}
	t.Cleanup(func() { ensureWallRootfs = origEnsure })

	repo := t.TempDir()
	gitRun := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, "git", args...)
		c.Dir = repo
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	gitRun("init", "-b", "main")
	gitRun("config", "user.email", "test@example.com")
	gitRun("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun("add", "README.md")
	gitRun("commit", "-m", "init")

	cases := []struct {
		name string
		args NewArgs
	}{
		{
			name: "plain scratch",
			args: NewArgs{
				Name:      "refuse-plain",
				Wall:      "plain",
				Cwd:       t.TempDir(),
				Argv:      []string{"/bin/sh", "-c", "sleep 10"},
				MemoryMax: 2 << 30,
			},
		},
		{
			name: "plain worktree",
			args: NewArgs{
				Name:      "refuse-plain-wt",
				Wall:      "plain",
				Cwd:       repo,
				Worktree:  true,
				Argv:      []string{"/bin/sh", "-c", "sleep 10"},
				MemoryMax: 2 << 30,
			},
		},
		{
			name: "process scratch",
			args: NewArgs{
				Name:      "refuse-proc",
				Wall:      "process",
				Argv:      []string{"/bin/sh", "-c", "sleep 10"},
				MemoryMax: 2 << 30,
			},
		},
		{
			name: "process worktree",
			args: NewArgs{
				Name:      "refuse-proc-wt",
				Wall:      "process",
				Cwd:       repo,
				Worktree:  true,
				Argv:      []string{"/bin/sh", "-c", "sleep 10"},
				MemoryMax: 2 << 30,
			},
		},
		{
			name: "process deferred worktree",
			args: NewArgs{
				Name:       "refuse-proc-defer-wt",
				Wall:       "process",
				Cwd:        repo,
				Worktree:   true,
				Argv:       []string{"/bin/sh", "-c", "sleep 10"},
				MemoryMax:  2 << 30,
				DeferStart: true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.args)
			var pe *proto.Error
			if !errors.As(err, &pe) || pe.Code != api.CodeNoRoom {
				t.Fatalf("New(%s) = %v, want no_room", tc.name, err)
			}
			if entries, rerr := os.ReadDir(paths.SessionsDir()); rerr == nil && len(entries) != 0 {
				var names []string
				for _, e := range entries {
					names = append(names, e.Name())
				}
				t.Fatalf("refused New(%s) leaked session dirs: %v", tc.name, names)
			}
			wtOut := gitRun("worktree", "list", "--porcelain")
			if strings.Count(wtOut, "worktree ") != 1 {
				t.Fatalf("refused New(%s) leaked git worktree:\n%s", tc.name, wtOut)
			}
			brOut := strings.TrimSpace(gitRun("branch", "--list", "--format=%(refname:short)"))
			if brOut != "main" {
				t.Fatalf("refused New(%s) leaked git branch: %q", tc.name, brOut)
			}
		})
	}
}
