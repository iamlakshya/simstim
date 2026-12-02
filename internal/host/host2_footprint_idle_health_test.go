package host

import (
	"context"
	"errors"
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
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
)

func TestHost2UnitMemoryLimitAndSystemdUserConsistency(t *testing.T) {
	// 1. Nitro normalization: 1500 MiB rounds up via nitro.NormalizeMemoryMiB in both admission and launch.
	raw := int64(1500) << 20
	normMiB, err := nitro.NormalizeMemoryMiB(raw)
	if err != nil {
		t.Fatalf("NormalizeMemoryMiB: %v", err)
	}
	mNitro := &Manifest{
		Limits: Limits{MemoryMax: raw},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: nitro.DriverName},
	}
	wantNitro := sandbox.MicroVMUnitMemoryMax(normMiB << 20)
	if got := unitMemoryLimit(mNitro); got != wantNitro {
		t.Fatalf("unitMemoryLimit(nitro 1500MiB) = %d, want %d (sandboxDeclaredMemory=%d)", got, wantNitro, sandboxDeclaredMemory(mNitro))
	}

	// 2. Explicit m.Limits.Declared is respected by unitMemoryLimit.
	mDeclared := &Manifest{
		Limits: Limits{MemoryMax: 1 << 30, Declared: 3 << 30},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
	}
	if got := unitMemoryLimit(mDeclared); got != 3<<30 {
		t.Fatalf("unitMemoryLimit(Declared=3GiB) = %d, want %d", got, int64(3<<30))
	}

	// 3. SystemdUser rejects "running" with unexpected exit code 3 (matching userManagerScopeWanted)
	// and respects gitScopeProbeTimeout.
	home := t.TempDir()
	rtDir := filepath.Join(home, "run")
	t.Setenv("XDG_RUNTIME_DIR", rtDir)
	sockDir := filepath.Join(rtDir, "systemd")
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sockDir, "private"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	sc := filepath.Join(binDir, "systemctl")
	if err := os.WriteFile(sc, []byte("#!/bin/sh\necho running\nexit 3\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if SystemdUser() {
		t.Fatal("SystemdUser accepted 'running' with exit code 3, want false")
	}

	// 4. Slow systemctl obeys gitScopeProbeTimeout instead of hanging.
	oldTimeout := gitScopeProbeTimeout
	gitScopeProbeTimeout = 80 * time.Millisecond
	t.Cleanup(func() { gitScopeProbeTimeout = oldTimeout })
	if err := os.WriteFile(sc, []byte("#!/bin/sh\nsleep 5\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if SystemdUser() {
		t.Fatal("SystemdUser returned true on hung systemctl")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("SystemdUser took %v on hung systemctl, want bounded timeout", elapsed)
	}
}

func TestHost2UnreadableDrainMarkFailsClosedAndFootprintLockBounded(t *testing.T) {
	outsideSessionForTest(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
		t.Fatal(err)
	}

	// 1. Corrupt JSON and empty-reason drain.json must fail closed everywhere.
	for name, body := range map[string]string{
		"corrupt":      `{not-json`,
		"empty_reason": `{"reason":"   ","since":"2026-12-01T00:00:00Z"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(paths.DrainFile(), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, ok, err := readDrainMark(); err == nil || ok {
				t.Fatalf("readDrainMark(%s) = (ok=%v, err=%v), want error", name, ok, err)
			}
			var pe *proto.Error
			if err := checkDrain(false); !errors.As(err, &pe) || pe.Code != api.CodeDraining {
				t.Fatalf("checkDrain(false, %s) = %v, want draining", name, err)
			}
			if err := admitSandbox(&Manifest{ID: "drn23456", Name: "d", Limits: Limits{MemoryMax: 1 << 20}, Wall: &WallRecord{Level: api.LevelProcess, Driver: "process"}}); !errors.As(err, &pe) || pe.Code != api.CodeDraining {
				t.Fatalf("admitSandbox(%s) = %v, want draining", name, err)
			}
			if _, err := SetDrain(true, "reboot"); !errors.As(err, &pe) || pe.Code != api.CodeDraining {
				t.Fatalf("SetDrain(%s) = %v, want draining error", name, err)
			}
			if cur := CurrentDrain(); cur == nil || !cur.Draining {
				t.Fatalf("CurrentDrain(%s) = %+v, want Draining=true", name, cur)
			}
		})
	}
	_ = os.Remove(paths.DrainFile())

	// 2. checkDrain waits for place.lock even when drain.json does not yet exist.
	oldWait := placeLockWait
	placeLockWait = 80 * time.Millisecond
	t.Cleanup(func() { placeLockWait = oldWait })

	unlock, err := lockPlace()
	if err != nil {
		t.Fatal(err)
	}
	var pe *proto.Error
	if err := checkDrain(false); !errors.As(err, &pe) || pe.Code != "busy" {
		unlock()
		t.Fatalf("checkDrain while place.lock held (no drain.json) = %v, want busy", err)
	}
	unlock()

	// 3. RecordFootprint respects footprintLockWait when footprint.json.lock is held.
	oldFPWait := footprintLockWait
	footprintLockWait = 80 * time.Millisecond
	t.Cleanup(func() { footprintLockWait = oldFPWait })

	lockPath := paths.FootprintFile() + ".lock"
	lf, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := unix.Flock(int(lf.Fd()), unix.LOCK_EX); err != nil {
		t.Fatalf("flock footprint lock: %v", err)
	}
	defer func() { _ = unix.Flock(int(lf.Fd()), unix.LOCK_UN) }()

	start := time.Now()
	if err := RecordFootprint(FootprintEntry{Kind: FootprintLinger, Target: "dev", Before: "off"}); !errors.As(err, &pe) || pe.Code != "busy" {
		t.Fatalf("RecordFootprint while locked = %v, want busy", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("RecordFootprint blocked for %v past footprintLockWait", time.Since(start))
	}
}

func TestHost2IdleQuotingDisableErrorsFootprintAndCorruptState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	rtDir := filepath.Join(home, "run")
	t.Setenv("XDG_RUNTIME_DIR", rtDir)

	// 1. IdleUnits quotes paths with spaces/quotes/% while keeping clean paths unquoted.
	svcClean, _ := IdleUnits("/usr/local/bin/helper", 30*time.Minute)
	if !strings.Contains(svcClean, "ExecStart=/usr/local/bin/helper idle check --after 30m0s") {
		t.Fatalf("clean path ExecStart:\n%s", svcClean)
	}
	svcSpaced, _ := IdleUnits(`/opt/my "dir"/100%/helper`, 30*time.Minute)
	if !strings.Contains(svcSpaced, `ExecStart="/opt/my \"dir\"/100%%/helper" idle check --after 30m0s`) {
		t.Fatalf("spaced path ExecStart:\n%s", svcSpaced)
	}

	// Set up fake systemd user socket + fake systemctl in PATH.
	if err := os.MkdirAll(filepath.Join(rtDir, "systemd"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rtDir, "systemd", "private"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	sc := filepath.Join(binDir, "systemctl")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// 2. IdleSetup("never") returns an error when disable fails on an installed timer.
	if err := os.MkdirAll(userUnitDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	timerPath := filepath.Join(userUnitDir(), idleUnit("timer"))
	if err := os.WriteFile(timerPath, []byte("[Timer]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\ncase \"$*\" in\n*is-system-running*) echo running; exit 0;;\n*disable*) echo 'disable failed' >&2; exit 1;;\n*) exit 0;;\nesac\n"
	if err := os.WriteFile(sc, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := IdleSetup("never"); err == nil || !strings.Contains(err.Error(), "disable") {
		t.Fatalf("IdleSetup(never) with failing disable = %v, want disable error", err)
	}
	_ = os.Remove(timerPath)

	// 3. IdleSetup(30m) propagates RecordFootprint failure BEFORE writing unit files.
	if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.FootprintFile(), []byte("{corrupt-footprint"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := IdleSetup("30m"); err == nil || !strings.Contains(err.Error(), "footprint") {
		t.Fatalf("IdleSetup(30m) with corrupt footprint = %v, want footprint error", err)
	}
	if exists(filepath.Join(userUnitDir(), idleUnit("service"))) || exists(timerPath) {
		t.Fatal("IdleSetup wrote idle units even though RecordFootprint failed")
	}

	// 4. IdleCheck returns an error on corrupt idle.json instead of silently overwriting it.
	if err := os.WriteFile(idleStatePath(), []byte("{corrupt-idle"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := IdleCheck(30*time.Minute, time.Now()); err == nil || !strings.Contains(err.Error(), "parse idle state") {
		t.Fatalf("IdleCheck(corrupt idle.json) = %v, want parse error", err)
	}
}

func TestHost2FactsIncludesLingerAndHealthHintsPunctuated(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	if err := wall.WriteCache(paths.WallProbes(), BootID(), version.Version, []wall.Probe{
		{Driver: "process", Level: wall.Process, OK: true},
	}); err != nil {
		t.Fatal(err)
	}

	oldProbe := factsSystemdProbe
	factsSystemdProbe = func() (bool, bool) { return true, false }
	t.Cleanup(func() { factsSystemdProbe = oldProbe })

	f := Facts()
	foundLinger := false
	for _, it := range f.Health {
		if it.ID == "linger" && it.Severity == api.HealthWarn {
			foundLinger = true
		}
	}
	if !foundLinger {
		t.Fatalf("Facts().Health missing linger warning when systemdUser=true linger=false: %+v", f.Health)
	}

	// Check sentence punctuation on health.go prose Try hints.
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	items := EvaluateHealth(HealthInput{
		Now:            now,
		RebootRequired: true,
		MemPSI:         15.0,
		RuntimePins: []supply.RuntimePinAge{{
			Kind: supply.KindVMM, Name: "cloud-hypervisor", Version: "49.0",
			Released: "2025-01-01", EOL: "2026-01-01",
		}},
	})
	for _, it := range items {
		switch it.ID {
		case "reboot", "memory-pressure", "runtime-eol":
			if it.Try == "" || it.Try[0] < 'A' || it.Try[0] > 'Z' || !strings.HasSuffix(it.Try, ".") {
				t.Errorf("health %s Try = %q, want capitalised sentence ending with full stop", it.ID, it.Try)
			}
			if it.ID == "runtime-eol" && !strings.Contains(it.Try, brand.Name) {
				t.Errorf("runtime-eol Try = %q, want brand name", it.Try)
			}
		}
	}

	// Verify procDirOwnedByUID returns true for our temp dir and false for a different UID.
	d := t.TempDir()
	if !procDirOwnedByUID(d, os.Getuid()) {
		t.Fatal("procDirOwnedByUID returned false for own UID")
	}
	if procDirOwnedByUID(d, os.Getuid()+1) {
		t.Fatal("procDirOwnedByUID returned true for mismatched UID")
	}
	_ = context.Background()
}
