package host

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/chv"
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

	_, err := Purge(api.PurgeArgs{Force: true})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "purge_incomplete" {
		t.Fatalf("Purge(Force: true) = %v, want purge_incomplete", err)
	}
	var res api.PurgeResult
	if uerr := json.Unmarshal(pe.Data, &res); uerr != nil || len(res.Kept) == 0 {
		t.Fatalf("expected kept entry in purge_incomplete Data on failed slot destroy, got data=%s err=%v", pe.Data, uerr)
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

	// Force Purge must retain the session directory and fail with purge_incomplete
	// rather than deleting under a live unit or claiming success.
	_, err := Purge(api.PurgeArgs{Force: true})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "purge_incomplete" {
		t.Fatalf("force Purge = %v, want purge_incomplete", err)
	}
	var res api.PurgeResult
	if uerr := json.Unmarshal(pe.Data, &res); uerr != nil {
		t.Fatalf("decode purge_incomplete Data %s: %v", pe.Data, uerr)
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

// TestPurgePreservesPriorDrainLockOwnAccountAndKeptWorktrees verifies Agy #3,
// Codex #3, and Codex #5.
func TestPurgePreservesPriorDrainLockOwnAccountAndKeptWorktrees(t *testing.T) {
	home := testhome.TempDir(t, "prgd-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	// 1. Pre-existing drain mark is restored (not deleted) when Purge aborts.
	priorAt := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	if err := writeDrainMarkAt("reboot", priorAt); err != nil {
		t.Fatal(err)
	}
	const vmID = "pdrn2345"
	vmM := &Manifest{
		Schema:    1,
		ID:        vmID,
		Name:      "unsaved-vm",
		Status:    Status{State: StateStopped},
		Wall:      &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
		SeedRepos: []api.SeedRepoRecord{{Name: "app", Dir: "/work"}},
	}
	if err := vmM.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := Purge(api.PurgeArgs{}); err == nil {
		t.Fatal("expected Purge to abort on uninspectable microVM repo")
	}
	gotDrain, ok, err := readDrainMark()
	if err != nil || !ok || gotDrain.Reason != "reboot" {
		t.Fatalf("drain mark after purge abort = (%+v, %v, %v), want reboot preserved", gotDrain, ok, err)
	}
	_ = os.RemoveAll(paths.SessionDir(vmID))

	// 2. OwnAccount LauncherDestroy runs in both FinishDetachedWalledOnExit and purgeOneSession.
	var mu sync.Mutex
	var destroyed []string
	prevDestroy := launcherDestroyFn
	launcherDestroyFn = func(_ context.Context, sessionID string) error {
		mu.Lock()
		destroyed = append(destroyed, sessionID)
		mu.Unlock()
		return nil
	}
	t.Cleanup(func() { launcherDestroyFn = prevDestroy })

	const own1 = "owna2345"
	const own2 = "ownb2345"
	for _, id := range []string{own1, own2} {
		om := &Manifest{
			Schema: 1,
			ID:     id,
			Name:   "own-" + id,
			Status: Status{State: StateStopped},
			Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName, OwnAccount: true},
		}
		if err := om.Save(); err != nil {
			t.Fatal(err)
		}
	}
	if removed, reason := FinishDetachedWalledOnExit(own1); !removed || reason != "" {
		t.Fatalf("FinishDetachedWalledOnExit(own1) = (%v, %q), want removed", removed, reason)
	}
	var res api.PurgeResult
	purgeOneSession(own2, true, &res)
	mu.Lock()
	gotDestroyed := append([]string(nil), destroyed...)
	mu.Unlock()
	if !slices.Contains(gotDestroyed, own1) || !slices.Contains(gotDestroyed, own2) {
		t.Fatalf("LauncherDestroy called for %v, want both %s and %s", gotDestroyed, own1, own2)
	}

	// 3. purgeOneSession waits on op.lock (Codex #5).
	const lockID = "plck2345"
	lm := &Manifest{Schema: 1, ID: lockID, Name: "locked-sess", Status: Status{State: StateStopped}}
	if err := lm.Save(); err != nil {
		t.Fatal(err)
	}
	unlock, err := LockSession(lockID)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var r api.PurgeResult
		purgeOneSession(lockID, true, &r)
	}()
	select {
	case <-done:
		unlock()
		t.Fatal("purgeOneSession deleted session while op.lock was held")
	case <-time.After(80 * time.Millisecond):
	}
	unlock()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("purgeOneSession did not finish after op.lock release")
	}

	// 4. purgeHostDirs preserves WorktreesDir and parent DataDir when a worktree is retained (Codex #3).
	wtFile := filepath.Join(WorktreesDir(), "repo", "wt1", "keep.txt")
	if err := os.MkdirAll(filepath.Join(WorktreesDir(), "repo", "wt1", ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wtFile, []byte("precious\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.DataDir(), "other.txt"), []byte("clean\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var dirRes api.PurgeResult
	purgeHostDirs(false, true, false, &dirRes)
	if _, err := os.Stat(wtFile); err != nil {
		t.Fatalf("purgeHostDirs wiped retained worktree file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(paths.DataDir(), "other.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected non-worktree sibling in DataDir to be removed, got %v", err)
	}

	// 5. Corrupt footprint.json records a Purge warning rather than silently dropping the error (Agy #3).
	if err := os.MkdirAll(paths.StateDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.FootprintFile(), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	res2, err := Purge(api.PurgeArgs{Force: true})
	if err != nil {
		t.Fatalf("Purge(Force: true) with corrupt footprint: %v", err)
	}
	foundWarn := false
	for _, w := range res2.Warnings {
		if strings.Contains(w, "footprint") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("Purge warnings = %v, want footprint error warning", res2.Warnings)
	}
}
