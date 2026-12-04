package host

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestUnpulledCommitsAndFinishSession(t *testing.T) {
	alertHome(t)
	id := "abcd2345"
	repoDir := filepath.Join(paths.WorkDir(id), "app")
	baseSHA := initTestGitRepo(t, repoDir)

	m := &Manifest{
		Schema:    1,
		ID:        id,
		Name:      "auth-fix",
		CreatedAt: time.Now().UTC(),
		Cwd:       repoDir,
		Agent:     AgentInfo{Kind: "shell"},
		Status:    Status{State: StateExited, Since: time.Now().UTC()},
		SeedRepos: []api.SeedRepoRecord{
			{Name: "app", Dir: repoDir, Branch: "main", SeedHead: baseSHA},
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	if got, err := UnpulledCommits(m); err != nil || got != 0 {
		t.Fatalf("UnpulledCommits at seed base = (%d, %v), want (0, nil)", got, err)
	}

	addTestGitCommit(t, repoDir, "b.txt", "c1\n", "commit 1")
	head2 := addTestGitCommit(t, repoDir, "c.txt", "c2\n", "commit 2")
	if got, err := UnpulledCommits(m); err != nil || got != 2 {
		t.Fatalf("UnpulledCommits after 2 commits = (%d, %v), want (2, nil)", got, err)
	}

	fin, err := FinishSession(id)
	if err != nil {
		t.Fatalf("FinishSession with unpulled commits: %v", err)
	}
	wantMsg := "auth-fix has 2 commits that you have not pulled, so it stopped instead of being removed"
	if fin.Action != "stopped" || fin.UnpulledCommits != 2 || fin.Message != wantMsg {
		t.Fatalf("FinishSession = %+v, want stopped/2/%q", fin, wantMsg)
	}
	after, err := LoadManifest(id)
	if err != nil {
		t.Fatalf("session was removed despite unpulled commits: %v", err)
	}
	if after.Status.State != StateStopped {
		t.Fatalf("state after FinishSession = %q, want %q", after.Status.State, StateStopped)
	}

	if err := RecordPulled(api.PulledArgs{ID: id, Commits: []string{head2}}); err != nil {
		t.Fatalf("RecordPulled: %v", err)
	}
	after, err = LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := UnpulledCommits(after); err != nil || got != 0 {
		t.Fatalf("UnpulledCommits after RecordPulled = (%d, %v), want (0, nil)", got, err)
	}

	fin, err = FinishSession(id)
	if err != nil {
		t.Fatalf("FinishSession after pull: %v", err)
	}
	if fin.Action != "removed" {
		t.Fatalf("FinishSession after pull = %+v, want removed", fin)
	}
	if _, err := LoadManifest(id); err == nil {
		t.Fatal("session manifest still exists after removal")
	}
}

func TestFinishSessionLocksAndStopsBeforeUnpulledCheck(t *testing.T) {
	alertHome(t)
	id := "fins2345"
	m := &Manifest{
		Schema: 1,
		ID:     id,
		Name:   "finish-lock",
		Run:    Runtime{Unit: UnitName(id)},
		Status: Status{State: StateIdle, Since: time.Now().UTC()},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	// 1. Holding op.lock causes FinishSession to return busy without deleting.
	unlock, err := lockSession(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FinishSession(id); !isProtoErrorCode(err, "busy") {
		unlock()
		t.Fatalf("FinishSession while op.lock held = %v, want busy", err)
	}
	unlock()

	// 2. Unstoppable unit aborts FinishSession with stop_failed and preserves session.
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
		return nil, errors.New("stop refused")
	}
	if _, err := FinishSession(id); !isProtoErrorCode(err, "stop_failed") {
		t.Fatalf("FinishSession on unstoppable unit = %v, want stop_failed", err)
	}
	if !exists(paths.Manifest(id)) {
		t.Fatal("FinishSession deleted session despite stop_failed")
	}
}

func TestFinishDetachedWalledOnExitRecordsSessionRemoved(t *testing.T) {
	alertHome(t)
	const id = "wrm23456"
	repoDir := filepath.Join(paths.WorkDir(id), "app")
	baseSHA := initTestGitRepo(t, repoDir)

	m := &Manifest{
		Schema:       1,
		ID:           id,
		Name:         "throwaway",
		CreatedAt:    time.Now().UTC(),
		Cwd:          repoDir,
		Agent:        AgentInfo{Kind: "claude"},
		Status:       Status{State: StateExited, Since: time.Now().UTC()},
		Wall:         &WallRecord{Level: "process", Driver: "process"},
		RemoveOnExit: true,
		SeedRepos:    []api.SeedRepoRecord{{Name: "app", Dir: repoDir, Branch: "main", SeedHead: baseSHA}},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	removed, stopReason := FinishDetachedWalledOnExit(id)
	if !removed || stopReason != "" {
		t.Fatalf("FinishDetachedWalledOnExit = (%v, %q), want (true, \"\")", removed, stopReason)
	}
	evs, err := ReadWatchEvents(id, 10)
	if err != nil {
		t.Fatalf("ReadWatchEvents: %v", err)
	}
	found := false
	for _, ev := range evs {
		if ev.Event == api.EventSessionRemoved && ev.Session == id && ev.Name == "throwaway" && ev.Agent == "claude" {
			found = true
		}
	}
	if !found {
		t.Fatalf("events after FinishDetachedWalledOnExit = %+v, want session_removed for %s", evs, id)
	}
}

func TestFinishDetachedWalledOnExitLocksDeletesChildrenAndKeepsDirtyWorktree(t *testing.T) {
	alertHome(t)
	t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))

	// 1. Primary with child session deletes child manifest too and honours op.lock.
	primaryID := "detp2345"
	childID := "detc2345"
	pm := &Manifest{
		Schema: 1,
		ID:     primaryID,
		Name:   "detached-primary",
		Status: Status{State: StateExited, Since: time.Now().UTC()},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
	}
	if err := pm.Save(); err != nil {
		t.Fatal(err)
	}
	cm := &Manifest{
		Schema:    1,
		ID:        childID,
		Name:      "detached-child",
		SandboxOf: primaryID,
		Status:    Status{State: StateExited, Since: time.Now().UTC()},
		Wall:      &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
	}
	if err := cm.Save(); err != nil {
		t.Fatal(err)
	}

	unlock, err := lockSession(primaryID)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		removed, _ := FinishDetachedWalledOnExit(primaryID)
		done <- removed
	}()
	select {
	case <-done:
		unlock()
		t.Fatal("FinishDetachedWalledOnExit bypassed op.lock")
	case <-time.After(60 * time.Millisecond):
	}
	unlock()
	if !<-done {
		t.Fatal("FinishDetachedWalledOnExit returned false after unlock")
	}
	if exists(paths.SessionDir(primaryID)) || exists(paths.SessionDir(childID)) {
		t.Fatal("FinishDetachedWalledOnExit left primary or child session dir behind")
	}

	// 2. Dirty managed worktree (0 unpulled commits, uncommitted dirty file) keeps
	// the session stopped, does not invoke beforeRemove, and does not emit removed.
	if _, err := exec.LookPath("git"); err == nil {
		repoDir := filepath.Join(t.TempDir(), "repo")
		initTestGitRepo(t, repoDir)
		dirtyID := "detw2345"
		gi, err := makeWorktree(repoDir, "wt-dirty", dirtyID, "")
		if err != nil {
			t.Fatalf("makeWorktree: %v", err)
		}
		if err := os.WriteFile(filepath.Join(gi.Worktree, "uncommitted.txt"), []byte("dirty\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dm := &Manifest{
			Schema: 1,
			ID:     dirtyID,
			Name:   "dirty-wt",
			Cwd:    gi.Worktree,
			Git:    gi,
			Status: Status{State: StateExited, Since: time.Now().UTC()},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
		}
		if err := dm.Save(); err != nil {
			t.Fatal(err)
		}
		beforeCalled := false
		removed, reason := FinishDetachedWalledOnExitWith(dirtyID, func() { beforeCalled = true })
		if removed || reason == "" {
			t.Fatalf("FinishDetachedWalledOnExitWith(dirty worktree) = (%v, %q), want (false, keep message)", removed, reason)
		}
		if beforeCalled {
			t.Fatal("beforeRemove was invoked despite worktree keep")
		}
		if !exists(paths.Manifest(dirtyID)) {
			t.Fatal("session manifest removed despite dirty worktree")
		}
	}

	// 3. Failure to remove SessionDir returns removed=false and does not emit session_removed.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		failID := "detf2345"
		fm := &Manifest{
			Schema: 1,
			ID:     failID,
			Name:   "remove-fail",
			Status: Status{State: StateExited, Since: time.Now().UTC()},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
		}
		if err := fm.Save(); err != nil {
			t.Fatal(err)
		}
		// Pre-create op.lock and lock a nested subdir read-only so removeSessionDir fails.
		unlockFail, err := lockSession(failID)
		if err != nil {
			t.Fatal(err)
		}
		unlockFail()
		sessionsDir := paths.SessionsDir()
		if err := os.Chmod(sessionsDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(sessionsDir, 0o700) })

		removed, reason := FinishDetachedWalledOnExit(failID)
		if removed || reason == "" {
			t.Fatalf("FinishDetachedWalledOnExit(removeSessionDir failure) = (%v, %q), want (false, reason)", removed, reason)
		}
		evs, _ := ReadWatchEvents(failID, 10)
		for _, ev := range evs {
			if ev.Event == api.EventSessionRemoved && ev.Session == failID {
				t.Fatalf("emitted session_removed despite removeSessionDir failure: %+v", ev)
			}
		}
	}
}
