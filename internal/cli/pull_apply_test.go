package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestPullApplyAndBranchNextStepEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	hosttest.SkipOnGit254(t)
	th := newTestHost(t)

	gitc := func(dir string, args ...string) string {
		t.Helper()
		out, err := runGit(dir, args...)
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(out)
	}

	remote := filepath.Join(th.h.Home, "src", "apply-app")
	if err := os.MkdirAll(remote, 0o755); err != nil {
		t.Fatal(err)
	}
	baseShared := "line 1\nline 2\nline 3\nline 4\nline 5\nline 6\nline 7\nline 8\n"
	gitc(remote, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(remote, "shared.txt"), []byte(baseShared), 0o644); err != nil {
		t.Fatal(err)
	}
	gitc(remote, "add", "shared.txt")
	gitc(remote, "commit", "-q", "-m", "base")

	local := filepath.Join(th.h.Root, "apply-clone")
	gitc(th.h.Root, "clone", "-q", remote, local)

	// Session makes a commit + dirty file on main.
	remoteShared := strings.Replace(baseShared, "line 8\n", "remote line 8\n", 1)
	if err := os.WriteFile(filepath.Join(remote, "shared.txt"), []byte(remoteShared), 0o644); err != nil {
		t.Fatal(err)
	}
	gitc(remote, "add", "shared.txt")
	gitc(remote, "commit", "-q", "-m", "remote edit")
	if err := os.WriteFile(filepath.Join(remote, "dirty.txt"), []byte("uncommitted\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	okSaid(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--name", "app", "--dir", remote, "--", "sleep", "60")
	t.Chdir(local)

	// 1. Mutually exclusive flag checks return exit code 2 before touching host.
	if errMsg, code := lineErr(t, "pull", "box/app", "--apply", "--into", "other"); code != 2 || !strings.Contains(errMsg, "--apply and --into") {
		t.Fatalf("--apply --into = exit %d: %s", code, errMsg)
	}
	if errMsg, code := lineErr(t, "pull", "box/app", "--apply", "--force"); code != 2 || !strings.Contains(errMsg, "--apply and --force") {
		t.Fatalf("--apply --force = exit %d: %s", code, errMsg)
	}

	// 2. Branch pull prints diffstat and `Next: git diff HEAD...<branch>`.
	out := okSaid(t, "pull", "box/app", "--into", "review/app")
	if !strings.Contains(out, "Changes: 1 file, +1 -1.") || !strings.Contains(out, "Next: git diff HEAD...review/app") {
		t.Fatalf("branch pull output missing diffstat or next step:\n%s", out)
	}

	// 3. Laptop makes a non-overlapping local edit on main (same branch as session!).
	localShared := strings.Replace(baseShared, "line 1\n", "local line 1\n", 1)
	if err := os.WriteFile(filepath.Join(local, "shared.txt"), []byte(localShared), 0o644); err != nil {
		t.Fatal(err)
	}
	gitc(local, "add", "shared.txt")
	gitc(local, "commit", "-q", "-m", "local edit")
	headBefore := gitc(local, "rev-parse", "HEAD")

	// 4. `pull --include-dirty --apply` performs a 3-way merge into the working tree.
	out = okSaid(t, "pull", "box/app", "--include-dirty", "--apply")
	if !strings.Contains(out, "Applied main from app on box to the working tree (2 files, +2 -1) (including uncommitted changes).") ||
		!strings.Contains(out, "Next: git status && git diff HEAD") {
		t.Fatalf("pull --apply output:\n%s", out)
	}
	if head := gitc(local, "rev-parse", "HEAD"); head != headBefore {
		t.Fatalf("HEAD moved on --apply: %s != %s", head, headBefore)
	}
	gotShared, err := os.ReadFile(filepath.Join(local, "shared.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotShared), "local line 1") || !strings.Contains(string(gotShared), "remote line 8") {
		t.Fatalf("3-way merge missing edits:\n%s", gotShared)
	}
	if gotDirty, err := os.ReadFile(filepath.Join(local, "dirty.txt")); err != nil || string(gotDirty) != "uncommitted\n" {
		t.Fatalf("dirty.txt = %q (%v), want uncommitted", gotDirty, err)
	}

	// 5. Conflicting local edit causes `pull --apply` to exit 1 and list the conflicted file.
	gitc(local, "reset", "--hard", "-q", "HEAD")
	_ = os.Remove(filepath.Join(local, "dirty.txt"))
	conflictShared := strings.Replace(localShared, "line 8\n", "CONFLICT local line 8\n", 1)
	if err := os.WriteFile(filepath.Join(local, "shared.txt"), []byte(conflictShared), 0o644); err != nil {
		t.Fatal(err)
	}
	gitc(local, "add", "shared.txt")
	gitc(local, "commit", "-q", "-m", "conflicting local edit")

	errOut, code := lineErr(t, "pull", "box/app", "--apply")
	if code != 1 {
		t.Fatalf("conflicting --apply exit = %d, want 1:\n%s", code, errOut)
	}
	if !strings.Contains(errOut, "shared.txt") || !strings.Contains(errOut, "conflicts") {
		t.Fatalf("conflicting --apply stderr missing file list:\n%s", errOut)
	}

	// 6. Unstaged local edit in a touched file fails with apply_dirty and writes nothing.
	gitc(local, "reset", "--hard", "-q", "HEAD~1")
	unstagedShared := strings.Replace(baseShared, "line 2\n", "unstaged local line 2\n", 1)
	if err := os.WriteFile(filepath.Join(local, "shared.txt"), []byte(unstagedShared), 0o644); err != nil {
		t.Fatal(err)
	}
	errOut, code = lineErr(t, "pull", "box/app", "--include-dirty", "--apply")
	if code != 1 {
		t.Fatalf("dirty --apply exit = %d, want 1:\n%s", code, errOut)
	}
	if !strings.Contains(errOut, "shared.txt has changes that are not staged") ||
		!strings.Contains(errOut, "git add shared.txt") ||
		strings.Contains(errOut, "conflicts") {
		t.Fatalf("dirty --apply stderr = %q", errOut)
	}
	if _, err := os.Stat(filepath.Join(local, "dirty.txt")); !os.IsNotExist(err) {
		t.Fatal("dirty --apply wrote dirty.txt despite refusal")
	}
}
