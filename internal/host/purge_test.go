package host_test

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

func homeTree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			rel += "/"
		}
		out = append(out, rel)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	slices.Sort(out)
	return out
}

func TestPurgeRestoresCleanHomeAndPreservesAgentLogins(t *testing.T) {
	h := hosttest.New(t)

	// Pre-existing user files (including an agent login file) stay untouched by host.Purge.
	bashrc := filepath.Join(h.Home, ".bashrc")
	if err := os.WriteFile(bashrc, []byte("# user bashrc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	claudeCreds := filepath.Join(h.Home, ".claude", ".credentials.json")
	if err := os.MkdirAll(filepath.Dir(claudeCreds), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(claudeCreds, []byte(`{"token":"test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := homeTree(t, h.Home)

	// Simulate what host add + sessions put on the host.
	h.Install("0.1.0-test", "")
	if err := os.MkdirAll(paths.ArtefactsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.ArtefactsDir(), "dummy"), []byte("a"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.ImagesDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.ImagesDir(), "img.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.AlertsConfig(), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	// Simulate a terminfo file recorded in footprint.json.
	tiFile := filepath.Join(h.Home, ".terminfo", "x", "xterm-ghostty")
	if err := os.MkdirAll(filepath.Dir(tiFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tiFile, []byte("ti"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := host.RecordFootprint(host.FootprintEntry{
		Kind:   host.FootprintTerminfo,
		Target: "xterm-ghostty",
		Path:   tiFile,
		Before: "dir_absent",
	}); err != nil {
		t.Fatal(err)
	}

	// Start a real session under hosttest.
	sess, err := host.New(host.NewArgs{
		Name: "purge-me",
		Cwd:  h.Home,
		Argv: []string{"/bin/sh", "-c", "exec sleep 60"},
	})
	if err != nil {
		t.Fatalf("host.New: %v", err)
	}

	res, err := host.Purge(api.PurgeArgs{})
	if err != nil {
		t.Fatalf("host.Purge: %v", err)
	}
	if !slices.Contains(res.RemovedSessions, sess.ID) {
		t.Errorf("RemovedSessions = %v, want %s", res.RemovedSessions, sess.ID)
	}
	if !slices.Contains(res.LoginFiles, "~/.claude/.credentials.json") {
		t.Errorf("LoginFiles = %v, want ~/.claude/.credentials.json", res.LoginFiles)
	}
	if len(res.Kept) != 0 {
		t.Errorf("unexpected Kept entries: %v", res.Kept)
	}

	// Home folder matches exact pre-add tree (user files + login file preserved,
	// everything the helper created is gone).
	after := homeTree(t, h.Home)
	if !slices.Equal(after, before) {
		t.Errorf("home tree mismatch after purge:\nbefore: %v\nafter:  %v", before, after)
	}
	if _, err := os.Stat(paths.RuntimeDir()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("RuntimeDir still exists after purge: %v", err)
	}
}

func runGitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

func initTestRepo(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, dir, "init", "-b", "main")
	runGitCmd(t, dir, "config", "user.email", "test@example.com")
	runGitCmd(t, dir, "config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, dir, "add", "README.md")
	runGitCmd(t, dir, "commit", "-m", "init")
}

func TestPurgeRefusesUnsavedWorktreeAndUnpulledSandboxUnlessForce(t *testing.T) {
	hosttest.SkipOnGit254(t)
	h := hosttest.New(t)
	h.Install("0.1.0-test", "")

	repoDir := filepath.Join(h.Home, "repo")
	initTestRepo(t, repoDir)

	// Start a session with a managed worktree.
	sess, err := host.New(host.NewArgs{
		Name:     "wt-sess",
		Cwd:      repoDir,
		Worktree: true,
		Argv:     []string{"/bin/sh", "-c", "exec sleep 60"},
	})
	if err != nil {
		t.Fatalf("host.New worktree: %v", err)
	}

	// Make an uncommitted change in the worktree.
	if err := os.WriteFile(filepath.Join(sess.Cwd, "dirty.txt"), []byte("unsaved\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Non-forced purge MUST refuse with unsaved and remove the drain mark.
	_, err = host.Purge(api.PurgeArgs{})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "unsaved" {
		t.Fatalf("Purge with dirty worktree = %v, want unsaved", err)
	}
	if !strings.Contains(pe.Message, "worktree") {
		t.Errorf("unsaved message = %q, want worktree detail", pe.Message)
	}
	if _, statErr := os.Stat(paths.DrainFile()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("drain.json was left behind after unsaved refusal: %v", statErr)
	}

	// Starting a new session works again once drain mark was cleared.
	s2, err := host.New(host.NewArgs{
		Name: "after-refusal",
		Cwd:  h.Home,
		Argv: []string{"/bin/sh", "-c", "exec sleep 60"},
	})
	if err != nil {
		t.Fatalf("host.New after unsaved refusal failed (drain mark stuck?): %v", err)
	}
	if _, err := host.Delete(s2.ID); err != nil {
		t.Fatalf("Delete s2: %v", err)
	}

	// Commit the file (still unpushed) -> purge MUST still refuse with unsaved.
	runGitCmd(t, sess.Cwd, "add", "dirty.txt")
	runGitCmd(t, sess.Cwd, "commit", "-m", "unpushed work")
	_, err = host.Purge(api.PurgeArgs{})
	if !errors.As(err, &pe) || pe.Code != "unsaved" {
		t.Fatalf("Purge with unpushed commit = %v, want unsaved", err)
	}

	// Force purge removes everything including the unsaved worktree.
	res, err := host.Purge(api.PurgeArgs{Force: true})
	if err != nil {
		t.Fatalf("Purge(Force: true): %v", err)
	}
	if !slices.Contains(res.RemovedSessions, sess.ID) {
		t.Errorf("RemovedSessions = %v, want %s", res.RemovedSessions, sess.ID)
	}
	if _, err := os.Stat(filepath.Join(h.Home, ".local", "share", brand.Name)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("DataDir still exists after forced purge: %v", err)
	}
}

func TestPurgeRefusesSandboxWithUnpulledCommits(t *testing.T) {
	hosttest.SkipOnGit254(t)
	h := hosttest.New(t)
	h.Install("0.1.0-test", "")

	// Create a stopped sandbox manifest with a seeded repo containing 1 unpulled commit.
	const id = "sbx23456"
	workRepo := filepath.Join(paths.WorkDir(id), "app")
	initTestRepo(t, workRepo)
	baseSHA := runGitCmd(t, workRepo, "rev-parse", "HEAD")
	if err := os.WriteFile(filepath.Join(workRepo, "feature.txt"), []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, workRepo, "add", "feature.txt")
	runGitCmd(t, workRepo, "commit", "-m", "sandbox commit")

	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "sbx",
		Cwd:    workRepo,
		Status: host.Status{State: host.StateStopped},
		Wall:   &host.WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess, WorkspaceHost: paths.WorkDir(id)},
		SeedRepos: []api.SeedRepoRecord{
			{Name: "app", Dir: workRepo, SeedHead: baseSHA},
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	_, err := host.Purge(api.PurgeArgs{})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "unsaved" || !strings.Contains(pe.Message, "1 commit not pulled") {
		t.Fatalf("Purge with unpulled sandbox = %v, want unsaved naming unpulled commit", err)
	}

	// Mark the commit pulled -> purge now succeeds cleanly.
	headSHA := runGitCmd(t, workRepo, "rev-parse", "HEAD")
	m.Pulled = []string{headSHA}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	res, err := host.Purge(api.PurgeArgs{})
	if err != nil {
		t.Fatalf("Purge after pull: %v", err)
	}
	if !slices.Contains(res.RemovedSessions, id) {
		t.Errorf("RemovedSessions = %v, want %s", res.RemovedSessions, id)
	}
}

func TestPurgeLoginFilesIgnoresDirectorySymlink(t *testing.T) {
	h := hosttest.New(t)
	h.Install("0.1.0-test", "")

	targetDir := t.TempDir()
	targetFile := filepath.Join(targetDir, "keep.txt")
	if err := os.WriteFile(targetFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(h.Home, ".config", "anthropic")
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetDir, linkPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	res, err := host.Purge(api.PurgeArgs{})
	if err != nil {
		t.Fatalf("host.Purge (symlink): %v", err)
	}
	if slices.Contains(res.LoginFiles, "~/.config/anthropic/") {
		t.Fatalf("Purge reported symlinked directory in LoginFiles: %v", res.LoginFiles)
	}
	if got, err := os.ReadFile(targetFile); err != nil || string(got) != "keep" {
		t.Fatalf("symlink target file = %q (err=%v), want keep", got, err)
	}

	// Replace symlink with a real directory -> Purge reports it.
	if err := os.Remove(linkPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(linkPath, 0o700); err != nil {
		t.Fatal(err)
	}
	res2, err := host.Purge(api.PurgeArgs{})
	if err != nil {
		t.Fatalf("host.Purge (real dir): %v", err)
	}
	if !slices.Contains(res2.LoginFiles, "~/.config/anthropic/") {
		t.Fatalf("Purge LoginFiles = %v, want ~/.config/anthropic/", res2.LoginFiles)
	}
}

func TestPurgeRefusesCorruptManifestAndUnreadableWorktrees(t *testing.T) {
	h := hosttest.New(t)
	h.Install("0.1.0-test", "")

	// Corrupt manifest in a session directory containing disk.img must fail closed
	// on ordinary Purge(Force: false) instead of deleting the session.
	id := host.NewID()
	sdir := paths.SessionDir(id)
	if err := os.MkdirAll(sdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sdir, "manifest.json"), []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}
	diskPath := filepath.Join(sdir, "disk.img")
	if err := os.WriteFile(diskPath, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := host.Purge(api.PurgeArgs{Force: false})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "unsaved" || !strings.Contains(pe.Message, id) {
		t.Fatalf("Purge(corrupt manifest) = %v, want unsaved error mentioning %s", err, id)
	}
	if _, statErr := os.Stat(diskPath); statErr != nil {
		t.Fatalf("Purge deleted disk.img despite corrupt manifest: %v", statErr)
	}

	// With --force, purge removes the damaged session.
	if _, err := host.Purge(api.PurgeArgs{Force: true}); err != nil {
		t.Fatalf("Purge(Force: true): %v", err)
	}
	if _, statErr := os.Stat(diskPath); !os.IsNotExist(statErr) {
		t.Fatalf("Force purge left disk.img behind: %v", statErr)
	}

	// Unreadable worktrees subdirectory must fail closed when non-root.
	if os.Geteuid() == 0 {
		return
	}
	badRepo := filepath.Join(host.WorktreesDir(), "repo-unreadable")
	if err := os.MkdirAll(badRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badRepo, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(badRepo, 0o700) })

	_, err = host.Purge(api.PurgeArgs{Force: false})
	if !errors.As(err, &pe) || pe.Code != "unsaved" || !strings.Contains(pe.Message, "could not inspect worktree directory") {
		t.Fatalf("Purge(unreadable worktree dir) = %v, want unsaved error", err)
	}
	_ = os.Chmod(badRepo, 0o700)

	// Force purge must preserve worktrees, runtime, images, artefacts and DataDir
	// when a session's op.lock cannot be acquired (Agy #3 / Codex #2).
	h.Install("0.1.0-test", "")
	const lockedID = "lock2345"
	lockedM := &host.Manifest{
		Schema: 1,
		ID:     lockedID,
		Name:   "locked-session",
		Status: host.Status{State: host.StateStopped},
	}
	if err := lockedM.Save(); err != nil {
		t.Fatal(err)
	}
	wtMarker := filepath.Join(host.WorktreesDir(), "repo-a", "wt-a", ".git")
	if err := os.MkdirAll(filepath.Dir(wtMarker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wtMarker, []byte("gitdir: /tmp/x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		filepath.Join(paths.ArtefactsDir(), "keep.bin"),
		filepath.Join(paths.ImagesDir(), "keep.json"),
		filepath.Join(paths.RuntimeDir(), "keep.sock"),
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	unlock, err := host.LockSession(lockedID)
	if err != nil {
		t.Fatalf("LockSession(%s): %v", lockedID, err)
	}
	defer unlock()

	_, err = host.Purge(api.PurgeArgs{Force: true})
	var pErr *proto.Error
	if !errors.As(err, &pErr) || pErr.Code != "purge_incomplete" {
		t.Fatalf("Purge(Force: true, locked) = %v, want purge_incomplete error", err)
	}
	if !strings.Contains(pErr.Hint, "host rm <host> --purge") {
		t.Fatalf("purge_incomplete hint = %q, want retry hint", pErr.Hint)
	}
	var partial api.PurgeResult
	if uerr := json.Unmarshal(pErr.Data, &partial); uerr != nil || len(partial.Kept) == 0 {
		t.Fatalf("purge_incomplete Data = %s (err=%v), want kept session details", pErr.Data, uerr)
	}
	for _, p := range []string{
		paths.Manifest(lockedID),
		wtMarker,
		filepath.Join(paths.ArtefactsDir(), "keep.bin"),
		filepath.Join(paths.ImagesDir(), "keep.json"),
		filepath.Join(paths.RuntimeDir(), "keep.sock"),
		paths.BinDir(),
	} {
		if _, statErr := os.Stat(p); statErr != nil {
			t.Fatalf("partial forced purge deleted %s while session %s remained locked: %v", p, lockedID, statErr)
		}
	}
}
