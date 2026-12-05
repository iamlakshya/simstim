package host

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

func initTestGitRepo(t *testing.T, dir string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	for k, v := range map[string]string{
		"GIT_AUTHOR_NAME":     "test",
		"GIT_AUTHOR_EMAIL":    "test@example.com",
		"GIT_COMMITTER_NAME":  "test",
		"GIT_COMMITTER_EMAIL": "test@example.com",
		"GIT_CONFIG_GLOBAL":   os.DevNull,
	} {
		t.Setenv(k, v)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) string {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = dir
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "a.txt")
	runGit("commit", "-q", "-m", "initial")
	return runGit("rev-parse", "HEAD")
}

func addTestGitCommit(t *testing.T, dir, file, content, msg string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", file}, {"commit", "-q", "-m", msg}} {
		c := exec.Command("git", args...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	c := exec.Command("git", "rev-parse", "HEAD")
	c.Dir = dir
	out, err := c.Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func TestPruneSessionsDryRunStoppedBeforeAndUnpulled(t *testing.T) {
	alertHome(t)
	now := time.Now().UTC()

	saveStopped := func(id, name string, stoppedAt time.Time, dirty bool) {
		t.Helper()
		repoDir := filepath.Join(paths.WorkDir(id), "repo")
		baseSHA := initTestGitRepo(t, repoDir)
		if dirty {
			addTestGitCommit(t, repoDir, "dirty.txt", "change\n", "unpulled")
		}
		m := &Manifest{
			Schema:    1,
			ID:        id,
			Name:      name,
			CreatedAt: stoppedAt.Add(-time.Hour),
			Cwd:       repoDir,
			Agent:     AgentInfo{Kind: "shell"},
			Status:    Status{State: StateStopped, Since: stoppedAt},
			SeedRepos: []api.SeedRepoRecord{{Name: "repo", Dir: repoDir, Branch: "main", SeedHead: baseSHA}},
		}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
	}

	saveStopped("old23456", "old-clean", now.Add(-10*24*time.Hour), false)
	saveStopped("new23456", "new-clean", now.Add(-1*time.Hour), false)
	saveStopped("drt23456", "old-dirty", now.Add(-9*24*time.Hour), true)

	cutoff := now.Add(-7 * 24 * time.Hour)
	dry, err := PruneSessions(api.PruneArgs{StoppedBefore: &cutoff, DryRun: true})
	if err != nil {
		t.Fatalf("PruneSessions dry-run: %v", err)
	}
	if len(dry.Sessions) != 2 {
		t.Fatalf("dry-run sessions = %+v, want 2 (old-clean, old-dirty)", dry.Sessions)
	}
	if dry.Sessions[0].ID != "old23456" || dry.Sessions[0].Action != "would_remove" {
		t.Fatalf("dry-run[0] = %+v, want old23456 would_remove", dry.Sessions[0])
	}
	if dry.Sessions[1].ID != "drt23456" || dry.Sessions[1].Action != "kept" || dry.Sessions[1].UnpulledCommits != 1 {
		t.Fatalf("dry-run[1] = %+v, want drt23456 kept (1 unpulled)", dry.Sessions[1])
	}
	if _, err := LoadManifest("old23456"); err != nil {
		t.Fatal("dry-run removed old-clean")
	}

	res, err := PruneSessions(api.PruneArgs{StoppedBefore: &cutoff, DryRun: false})
	if err != nil {
		t.Fatalf("PruneSessions apply: %v", err)
	}
	if len(res.Sessions) != 2 || res.Sessions[0].Action != "removed" || res.Sessions[1].Action != "kept" {
		t.Fatalf("apply sessions = %+v", res.Sessions)
	}
	if _, err := LoadManifest("old23456"); err == nil {
		t.Fatal("old-clean still exists after prune")
	}
	if _, err := LoadManifest("drt23456"); err != nil {
		t.Fatal("old-dirty was removed despite unpulled commit")
	}
	if _, err := LoadManifest("new23456"); err != nil {
		t.Fatal("new-clean was removed despite --stopped-before")
	}
}

func TestPruneSessionsSkipsSandboxChildren(t *testing.T) {
	alertHome(t)
	now := time.Now().UTC()

	savePrimaryAndChild := func(primaryID, childID, name string, dirty bool) {
		t.Helper()
		repoDir := filepath.Join(paths.WorkDir(primaryID), "repo")
		baseSHA := initTestGitRepo(t, repoDir)
		if dirty {
			addTestGitCommit(t, repoDir, "unpulled.txt", "work\n", "unpulled commit")
		}
		pm := &Manifest{
			Schema:    1,
			ID:        primaryID,
			Name:      name,
			CreatedAt: now.Add(-2 * time.Hour),
			Cwd:       repoDir,
			Agent:     AgentInfo{Kind: "claude"},
			Status:    Status{State: StateStopped, Since: now.Add(-time.Hour)},
			Wall:      &WallRecord{Level: "process", Driver: "process"},
			SeedRepos: []api.SeedRepoRecord{{Name: "repo", Dir: repoDir, Branch: "main", SeedHead: baseSHA}},
		}
		cm := &Manifest{
			Schema:    1,
			ID:        childID,
			Name:      name + "-shell",
			SandboxOf: primaryID,
			CreatedAt: now.Add(-2 * time.Hour),
			Cwd:       repoDir,
			Agent:     AgentInfo{Kind: "shell"},
			Status:    Status{State: StateStopped, Since: now.Add(-time.Hour)},
			Wall:      &WallRecord{Level: "process", Driver: "process"},
		}
		if err := pm.Save(); err != nil {
			t.Fatal(err)
		}
		if err := cm.Save(); err != nil {
			t.Fatal(err)
		}
	}

	// Clean primary + child and dirty primary + child.
	savePrimaryAndChild("prm33333", "chd33333", "clean-box", false)
	savePrimaryAndChild("prm22222", "chd22222", "dirty-box", true)

	// Dry-run lists only the two primary sandboxes (never double-counting children).
	dry, err := PruneSessions(api.PruneArgs{DryRun: true})
	if err != nil {
		t.Fatalf("PruneSessions dry-run: %v", err)
	}
	if len(dry.Sessions) != 2 {
		t.Fatalf("dry-run sessions = %+v, want 2 primary sandboxes only", dry.Sessions)
	}
	for _, row := range dry.Sessions {
		if row.ID == "chd33333" || row.ID == "chd22222" {
			t.Fatalf("dry-run unexpectedly listed child session %+v", row)
		}
	}

	// Real prune deletes clean primary + its child (no error rows) and keeps dirty primary + its child.
	res, err := PruneSessions(api.PruneArgs{DryRun: false})
	if err != nil {
		t.Fatalf("PruneSessions apply: %v", err)
	}
	if len(res.Sessions) != 2 {
		t.Fatalf("apply sessions = %+v, want 2 rows", res.Sessions)
	}
	byID := map[string]api.PruneSession{}
	for _, row := range res.Sessions {
		byID[row.ID] = row
		if row.Action == "error" {
			t.Fatalf("unexpected prune error row: %+v", row)
		}
	}
	if byID["prm33333"].Action != "removed" || byID["prm22222"].Action != "kept" {
		t.Fatalf("unexpected prune actions: %+v", byID)
	}
	if _, err := LoadManifest("prm33333"); err == nil {
		t.Fatal("clean primary still exists after prune")
	}
	if _, err := LoadManifest("chd33333"); err == nil {
		t.Fatal("clean child was not removed with its primary")
	}
	if _, err := LoadManifest("prm22222"); err != nil {
		t.Fatalf("dirty primary was removed despite unpulled commit: %v", err)
	}
	if _, err := LoadManifest("chd22222"); err != nil {
		t.Fatalf("child of kept dirty primary was silently deleted: %v", err)
	}
}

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

	// 1b. Seeded repo with unpulled commit on a non-checked-out branch must be counted (Codex #1).
	const brID = "brch2345"
	brRepo := filepath.Join(paths.WorkDir(brID), "app")
	baseSHA := initTestGitRepo(t, brRepo)
	gitStep := func(args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = brRepo
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	gitStep("checkout", "-q", "-b", "feature")
	addTestGitCommit(t, brRepo, "feat.txt", "work\n", "unpulled feature commit")
	gitStep("checkout", "-q", "main")
	brM := &Manifest{
		Schema:    1,
		ID:        brID,
		Name:      "feature-branch-repo",
		Cwd:       brRepo,
		Agent:     AgentInfo{Kind: "shell"},
		Status:    Status{State: StateStopped, Since: time.Now().UTC().Add(-time.Hour)},
		SeedRepos: []api.SeedRepoRecord{{Name: "app", Dir: brRepo, Branch: "main", SeedHead: baseSHA}},
	}
	if n, err := UnpulledCommits(brM); err != nil || n != 1 {
		t.Fatalf("UnpulledCommits(unpulled feature branch while on main) = (%d, %v), want (1, nil)", n, err)
	}
	// A managed worktree counts only HEAD + its own branch, ignoring unrelated branches.
	wtM := &Manifest{
		Schema: 1,
		ID:     "wtrb2345",
		Name:   "managed-wt",
		Cwd:    brRepo,
		Agent:  AgentInfo{Kind: "shell"},
		Git:    &GitInfo{Worktree: brRepo, Branch: "main", BaseSHA: baseSHA},
	}
	if n, err := UnpulledCommits(wtM); err != nil || n != 0 {
		t.Fatalf("UnpulledCommits(managed worktree on main with unrelated feature branch) = (%d, %v), want (0, nil)", n, err)
	}
	// When the managed worktree's own recorded branch ("feature") has unpulled
	// commits while HEAD points at base ("main"), those commits must be counted.
	wtOwnBranchM := &Manifest{
		Schema: 1,
		ID:     "wtob2345",
		Name:   "managed-wt-own-branch",
		Cwd:    brRepo,
		Agent:  AgentInfo{Kind: "shell"},
		Git:    &GitInfo{Worktree: brRepo, Branch: "feature", BaseSHA: baseSHA},
	}
	if n, err := UnpulledCommits(wtOwnBranchM); err != nil || n != 1 {
		t.Fatalf("UnpulledCommits(managed worktree with unpulled commits on recorded branch while HEAD at base) = (%d, %v), want (1, nil)", n, err)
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

func TestPruneSessionsPropagatesPruneImagesError(t *testing.T) {
	alertHome(t)
	// A corrupt manifest causes PruneImages -> sessionImageRefs to fail closed.
	badID := "badp2345"
	if err := os.MkdirAll(paths.SessionDir(badID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Manifest(badID), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := PruneSessions(api.PruneArgs{DryRun: false}); err == nil {
		t.Fatal("PruneSessions(DryRun: false) swallowed PruneImages error on corrupt manifest")
	}
}
