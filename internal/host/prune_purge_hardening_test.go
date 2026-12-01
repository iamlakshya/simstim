package host

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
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

// TestUnpulledCommitsFailsClosedOnGitErrorAndMicroVM verifies Agy #2 / Codex #1
// & #2: damaged repos and microVM guest-disk paths return errors from
// UnpulledCommits so FinishSession, PruneSessions, FinishDetachedWalledOnExit,
// and Purge all preserve the session.
func TestUnpulledCommitsFailsClosedOnGitErrorAndMicroVM(t *testing.T) {
	home := testhome.TempDir(t, "unpl-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	// 1. Corrupt git repository fails closed across UnpulledCommits & PruneSessions.
	const badID = "badr2345"
	badRepo := filepath.Join(paths.WorkDir(badID), "app")
	if err := os.MkdirAll(filepath.Join(badRepo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badRepo, ".git", "HEAD"), []byte("corrupt-ref\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badM := &Manifest{
		Schema:    1,
		ID:        badID,
		Name:      "corrupt-repo",
		Cwd:       badRepo,
		Agent:     AgentInfo{Kind: "shell"},
		Status:    Status{State: StateStopped, Since: time.Now().UTC().Add(-time.Hour)},
		SeedRepos: []api.SeedRepoRecord{{Name: "app", Dir: badRepo, SeedHead: strings.Repeat("a", 40)}},
	}
	if err := badM.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := UnpulledCommits(badM); err == nil {
		t.Fatal("UnpulledCommits(corrupt repo) returned nil error, want failure")
	}

	// 2. MicroVM manifest with guest path fails closed instead of statting host.
	const vmID = "vmrp2345"
	vmM := &Manifest{
		Schema:    1,
		ID:        vmID,
		Name:      "microvm-repo",
		Cwd:       "/work",
		Agent:     AgentInfo{Kind: "claude"},
		Status:    Status{State: StateStopped, Since: time.Now().UTC().Add(-time.Hour)},
		Wall:      &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName, WorkspaceGuest: "/work"},
		SeedRepos: []api.SeedRepoRecord{{Name: "app", Dir: "/work", SeedHead: strings.Repeat("b", 40)}},
	}
	if err := vmM.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := UnpulledCommits(vmM); err == nil {
		t.Fatal("UnpulledCommits(microVM guest path) returned nil error, want failure")
	}

	// PruneSessions keeps both sessions rather than deleting them.
	pruneRes, err := PruneSessions(api.PruneArgs{DryRun: false})
	if err != nil {
		t.Fatalf("PruneSessions: %v", err)
	}
	byID := map[string]api.PruneSession{}
	for _, s := range pruneRes.Sessions {
		byID[s.ID] = s
	}
	for _, id := range []string{badID, vmID} {
		if byID[id].Action != "kept" {
			t.Fatalf("PruneSessions[%s] = %+v, want kept", id, byID[id])
		}
		if _, err := LoadManifest(id); err != nil {
			t.Fatalf("session %s was deleted despite inspection error: %v", id, err)
		}
	}

	// FinishDetachedWalledOnExit preserves microVM session on error.
	if removed, reason := FinishDetachedWalledOnExit(vmID); removed || reason == "" {
		t.Fatalf("FinishDetachedWalledOnExit(microVM) = (%v, %q), want (false, non-empty)", removed, reason)
	}

	// Non-forced Purge refuses with unsaved.
	_, err = Purge(api.PurgeArgs{})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "unsaved" {
		t.Fatalf("Purge(microVM/corrupt) = %v, want unsaved", err)
	}
}

// TestPruneSessionsLocksRechecksAndSkipsResumedSession verifies Codex #4:
// pruneOneCandidate holds op.lock across reload + alive check + delete so a
// session that resumed after initial candidate selection is never deleted.
func TestPruneSessionsLocksRechecksAndSkipsResumedSession(t *testing.T) {
	home := testhome.TempDir(t, "prlc-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	const id = "prlc2345"
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   "resumed-mid-prune",
		Agent:  AgentInfo{Kind: "shell"},
		Status: Status{State: StateStopped, Since: time.Now().UTC().Add(-2 * time.Hour)},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	// Simulate the session resuming after initial selection: listen on its socket
	// and update manifest state to working before pruneOneCandidate runs.
	sock := paths.Socket(id)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	resumed := *m
	resumed.Status.State = StateWorking
	if err := resumed.Save(); err != nil {
		t.Fatal(err)
	}

	if row, include := pruneOneCandidate(m, nil); include {
		t.Fatalf("pruneOneCandidate deleted or reported resumed session: %+v", row)
	}
	if _, err := LoadManifest(id); err != nil {
		t.Fatalf("resumed session manifest was deleted: %v", err)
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
