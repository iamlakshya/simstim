package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestFootprintRecordDeduplicatesAndPreservesInitialBefore(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))

	if entries, err := LoadFootprint(); err != nil || len(entries) != 0 {
		t.Fatalf("empty LoadFootprint = %v, %v", entries, err)
	}
	if err := RecordFootprint(FootprintEntry{Kind: FootprintLinger, Target: "dev", Before: "off"}); err != nil {
		t.Fatalf("RecordFootprint linger: %v", err)
	}
	// Recording the same kind+target+path again keeps the first Before value.
	if err := RecordFootprint(FootprintEntry{Kind: FootprintLinger, Target: "dev", Before: "on"}); err != nil {
		t.Fatalf("RecordFootprint duplicate: %v", err)
	}
	if err := RecordFootprint(FootprintEntry{Kind: FootprintSlice, Target: brand.Slice, Before: "none"}); err != nil {
		t.Fatalf("RecordFootprint slice: %v", err)
	}
	entries, err := LoadFootprint()
	if err != nil {
		t.Fatalf("LoadFootprint: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries len = %d, want 2: %+v", len(entries), entries)
	}
	if entries[0].Kind != FootprintLinger || entries[0].Before != "off" || entries[0].At.IsZero() {
		t.Errorf("entries[0] = %+v, want linger before=off with timestamp", entries[0])
	}
	if entries[1].Kind != FootprintSlice || entries[1].Before != "none" {
		t.Errorf("entries[1] = %+v, want slice before=none", entries[1])
	}
}

func TestDrainMarkBlocksStartsWhilePurgeRuns(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))

	// Without drain.json, both walled and unwalled pass.
	if err := checkDrain(false); err != nil {
		t.Fatalf("checkDrain(false) without mark = %v", err)
	}
	if err := checkDrain(true); err != nil {
		t.Fatalf("checkDrain(true) without mark = %v", err)
	}

	// Non-purge drain refuses walled starts, allows unwalled.
	unlock, err := lockPlace()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeDrainMark("kernel update"); err != nil {
		unlock()
		t.Fatal(err)
	}
	unlock()

	if err := checkDrain(false); err != nil {
		t.Errorf("non-purge drain refused unwalled start: %v", err)
	}
	var pe *proto.Error
	if err := checkDrain(true); !errors.As(err, &pe) || pe.Code != "draining" {
		t.Errorf("non-purge drain walled = %v, want draining", err)
	}

	// Purge drain refuses EVERY start (walled or unwalled), including host.New.
	unlock, err = lockPlace()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeDrainMark(DrainReasonPurge); err != nil {
		unlock()
		t.Fatal(err)
	}
	unlock()

	for _, walled := range []bool{false, true} {
		if err := checkDrain(walled); !errors.As(err, &pe) || pe.Code != "draining" {
			t.Errorf("purge drain(walled=%v) = %v, want draining", walled, err)
		}
	}
	if _, err := New(NewArgs{Wall: "none", Argv: []string{"/bin/sh", "-c", "true"}}); !errors.As(err, &pe) || pe.Code != "draining" {
		t.Errorf("New(none) while purging = %v, want draining", err)
	}
	if _, err := New(NewArgs{Wall: "process", Argv: []string{"/bin/sh", "-c", "true"}}); !errors.As(err, &pe) || pe.Code != "draining" {
		t.Errorf("New(process) while purging = %v, want draining", err)
	}

	// Clearing the mark restores starts.
	unlock, err = lockPlace()
	if err != nil {
		t.Fatal(err)
	}
	if err := clearDrainMark(); err != nil {
		unlock()
		t.Fatal(err)
	}
	unlock()
	if err := checkDrain(false); err != nil {
		t.Errorf("after clearDrainMark: %v", err)
	}
	if _, err := os.Stat(paths.DrainFile()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("drain.json still exists: %v", err)
	}
}

func TestUndoFootprintNewestFirstAndSafeTerminfoRemoval(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))

	// Create two terminfo entries and an unrelated file outside ~/.terminfo.
	tiA := filepath.Join(home, ".terminfo", "x", "xterm-a")
	tiB := filepath.Join(home, ".terminfo", "x", "xterm-b")
	outside := filepath.Join(home, "keep-me.txt")
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	ownUnit := filepath.Join(unitDir, restoreUnit())
	otherUnit := filepath.Join(unitDir, "someone-else.service")
	// set-property leaves this folder; the slice entry removes it once empty.
	if err := os.MkdirAll(filepath.Join(home, ".config", "systemd", "user.control"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{tiA, tiB, outside, ownUnit, otherUnit} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	entries := []FootprintEntry{
		{Kind: FootprintSlice, Target: "s.slice", Before: "none"},
		{Kind: FootprintUnit, Target: restoreUnit(), Path: ownUnit, Before: "absent"},
		// A unit entry may name only the helper's own units in the unit folder.
		{Kind: FootprintUnit, Target: "evil", Path: outside, Before: "absent"},
		{Kind: FootprintUnit, Target: "other", Path: otherUnit, Before: "absent"},
		{Kind: FootprintTerminfo, Target: "xterm-a", Path: tiA, Before: "dir_absent"},
		{Kind: FootprintTerminfo, Target: "xterm-b", Path: tiB, Before: "absent"},
		// Path outside ~/.terminfo must be ignored by undoFootprint.
		{Kind: FootprintTerminfo, Target: "evil", Path: outside, Before: "absent"},
		// Pre-existing terminfo entry must not be deleted.
		{Kind: FootprintTerminfo, Target: "preexisting", Path: tiA, Before: "present"},
	}
	var res api.PurgeResult
	undoFootprint(entries, &res)

	// Newest-first order: xterm-b removed before xterm-a.
	wantOrder := []string{"~/.terminfo/x/xterm-b", "~/.terminfo/x/xterm-a", "~/.config/systemd/user/" + restoreUnit()}
	if !slices.Equal(res.Removed, wantOrder) {
		t.Errorf("undoFootprint removed = %v, want %v", res.Removed, wantOrder)
	}
	if _, err := os.Stat(filepath.Join(home, ".terminfo")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("empty ~/.terminfo was not removed: %v", err)
	}
	for _, keep := range []string{outside, otherUnit} {
		if _, err := os.Stat(keep); err != nil {
			t.Errorf("%s was touched: %v", keep, err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "systemd", "user.control")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("empty user.control folder was not removed: %v", err)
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

	// 4. installTerminfoNamedContext refuses to run tic when RecordFootprintContext fails (Codex #6).
	if err := os.WriteFile(paths.FootprintFile(), []byte("{corrupt-footprint"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = unix.Flock(int(lf.Fd()), unix.LOCK_UN)
	binDir := t.TempDir()
	marker := filepath.Join(binDir, "tic-ran")
	ticScript := "#!/bin/sh\necho ran > " + marker + "\n"
	if err := os.WriteFile(filepath.Join(binDir, "tic"), []byte(ticScript), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := installTerminfoNamedContext(context.Background(), "reproterm", "reproterm|test,"); err == nil {
		t.Fatal("installTerminfoNamedContext succeeded despite corrupt footprint.json")
	}
	if _, serr := os.Stat(marker); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("tic ran despite RecordFootprintContext failure (stat=%v)", serr)
	}
}
