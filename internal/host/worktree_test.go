package host

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func wtGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

func initWorktreeTestRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	wtGit(t, repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wtGit(t, repo, "add", "README.md")
	wtGit(t, repo, "commit", "-m", "init")
	return repo
}

func TestWorktreeDetachedHeadProtectedOnRemoveAndCheck(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	repo := initWorktreeTestRepo(t)
	gi, err := makeWorktree(repo, "detached", "id1", "")
	if err != nil {
		t.Fatalf("makeWorktree: %v", err)
	}
	wtGit(t, gi.Worktree, "checkout", "--detach", "HEAD")
	if err := os.WriteFile(filepath.Join(gi.Worktree, "work.txt"), []byte("saved\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wtGit(t, gi.Worktree, "add", "work.txt")
	wtGit(t, gi.Worktree, "commit", "-m", "detached commit")

	detail, err := checkWorktreeUnsavedHere(context.Background(), &worktreeCheckArgs{
		RepoRoot: gi.RepoRoot,
		Worktree: gi.Worktree,
		Branch:   gi.Branch,
		BaseSHA:  gi.BaseSHA,
	})
	if err != nil {
		t.Fatalf("checkWorktreeUnsavedHere: %v", err)
	}
	if !strings.Contains(detail, "1 unpushed commit") {
		t.Fatalf("checkWorktreeUnsavedHere = %q, want 1 unpushed commit", detail)
	}

	note, err := removeWorktreeHere(context.Background(), gi)
	if err != nil {
		t.Fatalf("removeWorktreeHere: %v", err)
	}
	if !strings.Contains(note, "kept the worktree") || !strings.Contains(note, "1 new commit") {
		t.Fatalf("removeWorktreeHere = %q, want kept with 1 new commit", note)
	}
	if _, statErr := os.Stat(gi.Worktree); statErr != nil {
		t.Fatalf("worktree was removed despite detached commit: %v", statErr)
	}
	// Kept worktree must remain locked.
	list := wtGit(t, repo, "worktree", "list", "--porcelain")
	if !strings.Contains(list, "locked") {
		t.Fatalf("kept worktree lost its lock:\n%s", list)
	}
}

func TestWorktreeOrphanDetachedHeadAndErrors(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	repo := initWorktreeTestRepo(t)
	gi, err := makeWorktree(repo, "orphan", "id2", "")
	if err != nil {
		t.Fatalf("makeWorktree: %v", err)
	}
	// Detached HEAD at main (already on a branch) has 0 unpushed commits.
	wtGit(t, gi.Worktree, "checkout", "--detach", "HEAD")
	detail, err := checkWorktreeUnsavedHere(context.Background(), &worktreeCheckArgs{Worktree: gi.Worktree})
	if err != nil {
		t.Fatalf("clean detached check: %v", err)
	}
	if detail != "" {
		t.Fatalf("clean detached check = %q, want empty", detail)
	}

	// Add a commit only reachable from detached HEAD.
	if err := os.WriteFile(filepath.Join(gi.Worktree, "orphan.txt"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wtGit(t, gi.Worktree, "add", "orphan.txt")
	wtGit(t, gi.Worktree, "commit", "-m", "orphan commit")

	detail, err = checkWorktreeUnsavedHere(context.Background(), &worktreeCheckArgs{Worktree: gi.Worktree})
	if err != nil {
		t.Fatalf("orphan detached commit check: %v", err)
	}
	if !strings.Contains(detail, "1 unpushed commit") {
		t.Fatalf("orphan detached commit = %q, want 1 unpushed commit", detail)
	}

	// Corrupt HEAD must fail closed with an error rather than reporting clean.
	gitDir := wtGit(t, gi.Worktree, "rev-parse", "--git-dir")
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(gi.Worktree, gitDir)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("0000000000000000000000000000000000000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := checkWorktreeUnsavedHere(context.Background(), &worktreeCheckArgs{Worktree: gi.Worktree}); err == nil {
		t.Fatalf("corrupt HEAD check succeeded with %q, want error", got)
	}
}

func TestRemoveWorktreeReportsFailedBranchDelete(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	repo := initWorktreeTestRepo(t)
	gi, err := makeWorktree(repo, "keepbr", "id3", "")
	if err != nil {
		t.Fatalf("makeWorktree: %v", err)
	}
	wtGit(t, gi.Worktree, "checkout", "--detach", "HEAD")
	otherWT := filepath.Join(t.TempDir(), "other")
	wtGit(t, repo, "worktree", "add", otherWT, gi.Branch)

	note, err := removeWorktreeHere(context.Background(), gi)
	if err != nil {
		t.Fatalf("removeWorktreeHere: %v", err)
	}
	if strings.Contains(note, "and its branch") {
		t.Fatalf("removeWorktreeHere claimed branch removed: %q", note)
	}
	if !strings.Contains(note, "could not remove branch") {
		t.Fatalf("removeWorktreeHere = %q, want branch-delete warning", note)
	}
}
