package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func isolatePurgeInternalEnv(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	oldSelf, oldNS := SelfCgroup, CgroupNamespaces
	SelfCgroup = func() ([]byte, error) { return []byte("0::/user.slice/user-1000.slice/session-1.scope\n"), nil }
	CgroupNamespaces = func() (string, string, error) { return "cgroup:[1]", "cgroup:[1]", nil }
	t.Cleanup(func() { SelfCgroup, CgroupNamespaces = oldSelf, oldNS })
}

func TestPurgeRefusesOverlappingPurgeAndRestoresDrainOnPartialKeep(t *testing.T) {
	isolatePurgeInternalEnv(t)

	// 1. Overlapping purge must be refused while DrainReasonPurge is already set.
	if err := writeDrainMark(DrainReasonPurge); err != nil {
		t.Fatal(err)
	}
	if _, err := Purge(api.PurgeArgs{}); err == nil || !isProtoErrorCode(err, "busy") {
		t.Fatalf("Purge while already purging = %v, want busy", err)
	}
	if err := clearDrainMark(); err != nil {
		t.Fatal(err)
	}

	// 2. Partial purge (keepStateDir=true due to failed OwnAccount slot destroy)
	// must restore/clear DrainReasonPurge so the host is not wedged in purge drain.
	id := "prgd2345"
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   "own-slot",
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv", OwnAccount: true},
		Status: Status{State: StateStopped, Since: time.Now().UTC()},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	oldDestroy := launcherDestroyFn
	t.Cleanup(func() { launcherDestroyFn = oldDestroy })
	launcherDestroyFn = func(context.Context, string) error {
		return UserError("launcher_failed", "slot destroy failed", "Retry later.")
	}

	res, err := Purge(api.PurgeArgs{Force: true})
	if err != nil {
		t.Fatalf("Purge(Force: true) = %v", err)
	}
	if len(res.Kept) == 0 {
		t.Fatalf("expected kept entry on failed slot destroy, got %+v", res)
	}
	if mark, exists, derr := readDrainMark(); derr != nil || exists {
		t.Fatalf("drain mark after partial purge = (%+v, exists=%v, err=%v), want cleared", mark, exists, derr)
	}
}

func TestPurgeCheckedStopRetainsSessionAndFailsPreflight(t *testing.T) {
	isolatePurgeInternalEnv(t)

	id := "prgs2345"
	unit := UnitName(id)
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   "stuck-unit",
		Run:    Runtime{Unit: unit},
		Status: Status{State: StateIdle, Since: time.Now().UTC()},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	oldSys := systemctl
	oldPoll := stopUnitPollTimeout
	stopUnitPollTimeout = 30 * time.Millisecond
	t.Cleanup(func() {
		systemctl = oldSys
		stopUnitPollTimeout = oldPoll
	})
	systemctl = func(_ context.Context, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "show" {
			return []byte("loaded\n"), nil
		}
		return nil, errors.New("systemctl stop failed")
	}

	// Non-force Purge must abort in preflight and restore the drain mark.
	if _, err := Purge(api.PurgeArgs{}); err == nil || !isProtoErrorCode(err, "stop_failed") {
		t.Fatalf("non-force Purge on unstoppable unit = %v, want stop_failed", err)
	}
	if _, exists, derr := readDrainMark(); derr != nil || exists {
		t.Fatalf("drain mark not restored after failed preflight stop: exists=%v err=%v", exists, derr)
	}

	// Force Purge must retain the session directory rather than deleting under a live unit.
	res, err := Purge(api.PurgeArgs{Force: true})
	if err != nil {
		t.Fatalf("force Purge = %v", err)
	}
	if _, err := os.Stat(paths.Manifest(id)); err != nil {
		t.Fatalf("session manifest deleted despite stop_failed: %v (res=%+v)", err, res)
	}
	if len(res.RemovedSessions) != 0 || len(res.Kept) == 0 {
		t.Fatalf("expected session kept on stop_failed, got res=%+v", res)
	}
}

func TestHasRemainingWorktreesAndDataDirFailClosedOnReadErrors(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires non-root Unix permission enforcement")
	}
	dir := t.TempDir()
	wtDir := filepath.Join(dir, "worktrees")
	if err := os.MkdirAll(filepath.Join(wtDir, "repo-a"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(wtDir, "repo-a"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(wtDir, "repo-a"), 0o700) })
	if !hasRemainingWorktrees(wtDir) {
		t.Fatal("hasRemainingWorktrees returned false on unreadable repo dir, want fail-closed true")
	}

	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dataDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dataDir, 0o700) })
	var res api.PurgeResult
	purgeDataDirExceptWorktrees(dataDir, filepath.Join(dataDir, "worktrees"), dir, &res)
	if len(res.Kept) == 0 {
		t.Fatal("purgeDataDirExceptWorktrees dropped ReadDir error instead of recording res.Kept")
	}
}
