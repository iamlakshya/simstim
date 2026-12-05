package guest

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestGuestRenameForkBranches(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	workDir := t.TempDir()
	parentID := "abcd2345"
	childID := "efgh6723"
	parentMain := brand.Name + "/" + parentID + "/work"
	parentExtra := brand.Name + "/" + parentID + "/side"

	// Create main repo directly in workDir.
	runGit(workDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(workDir, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", "a.txt")
	runGit(workDir, "commit", "-m", "initial")
	runGit(workDir, "checkout", "-b", parentExtra)
	runGit(workDir, "checkout", "-b", parentMain)

	r := &runner{
		runDir:  t.TempDir(),
		managed: map[int]struct{}{},
	}
	err := r.renameForkBranches(context.Background(), StartReq{
		Session:        childID,
		ForkFromID:     parentID,
		WorkspaceGuest: workDir,
		Cwd:            workDir,
	}, os.Environ())
	if err != nil {
		t.Fatalf("renameForkBranches failed: %v", err)
	}

	wantHead := brand.Name + "/" + childID + "/work"
	if got := runGit(workDir, "rev-parse", "--abbrev-ref", "HEAD"); got != wantHead {
		t.Fatalf("HEAD branch = %q, want %q", got, wantHead)
	}
	branches := runGit(workDir, "for-each-ref", "--format=%(refname:short)", "refs/heads/")
	if !strings.Contains(branches, wantHead) {
		t.Errorf("missing renamed branch %q in %q", wantHead, branches)
	}
	wantExtra := brand.Name + "/" + childID + "/side"
	if !strings.Contains(branches, wantExtra) {
		t.Errorf("missing renamed extra branch %q in %q", wantExtra, branches)
	}
	if strings.Contains(branches, brand.Name+"/"+parentID+"/") {
		t.Errorf("parent prefix branches still exist: %q", branches)
	}
	if !strings.Contains(branches, "main") {
		t.Errorf("main branch should remain untouched: %q", branches)
	}

	// Verify a subsequent commit lands on refs/heads/<brand>/<childID>/work.
	if err := os.WriteFile(filepath.Join(workDir, "child.txt"), []byte("from child\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", "child.txt")
	runGit(workDir, "commit", "-m", "child commit")
	if got := runGit(workDir, "symbolic-ref", "HEAD"); got != "refs/heads/"+wantHead {
		t.Fatalf("commit landed on %q, want refs/heads/%s", got, wantHead)
	}
}
