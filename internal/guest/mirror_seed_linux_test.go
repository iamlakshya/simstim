//go:build linux

package guest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func runGuestTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=tester@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestApplyOneGuestSeedIntoExistingEmptyMountpoint(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	tmp := t.TempDir()
	srcRepo := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	runGuestTestGit(t, srcRepo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(srcRepo, "a.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGuestTestGit(t, srcRepo, "add", "a.txt")
	runGuestTestGit(t, srcRepo, "commit", "-m", "init")
	head := runGuestTestGit(t, srcRepo, "rev-parse", "HEAD")

	// Dirty tracked edit
	if err := os.WriteFile(filepath.Join(srcRepo, "a.txt"), []byte("v2 dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stageDir := filepath.Join(tmp, "stage")
	if err := os.MkdirAll(filepath.Join(stageDir, "untracked-0", "scripts"), 0o700); err != nil {
		t.Fatal(err)
	}
	runGuestTestGit(t, srcRepo, "bundle", "create", filepath.Join(stageDir, "0.bundle"), "refs/heads/main")
	diffCmd := exec.Command("git", "-c", "diff.mnemonicPrefix=false", "-c", "diff.noprefix=false", "diff", "--binary", "HEAD")
	diffCmd.Dir = srcRepo
	patchBytes, err := diffCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "0.patch"), patchBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "untracked-0", "scripts", "run.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Destination already exists (like a bind-mounted empty workspace mountpoint).
	dest := filepath.Join(tmp, "workspace")
	if err := os.MkdirAll(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	err = applyOneGuestSeed(stageDir, dest, api.GuestSeedItem{
		Name:         "src",
		Branch:       "main",
		Origin:       "https://github.com/example/src.git",
		UserName:     "Dev",
		UserEmail:    "dev@example.com",
		BundleRel:    "0.bundle",
		PatchRel:     "0.patch",
		UntrackedRel: "untracked-0",
		CwdRel:       "empty-sub",
	}, false)
	if err != nil {
		t.Fatalf("applyOneGuestSeed: %v", err)
	}

	if gotHead := runGuestTestGit(t, dest, "rev-parse", "HEAD"); gotHead != head {
		t.Fatalf("HEAD = %s, want %s", gotHead, head)
	}
	if gotBranch := runGuestTestGit(t, dest, "symbolic-ref", "--short", "HEAD"); gotBranch != "main" {
		t.Fatalf("branch = %q, want main", gotBranch)
	}
	if gotA, err := os.ReadFile(filepath.Join(dest, "a.txt")); err != nil || string(gotA) != "v2 dirty\n" {
		t.Fatalf("a.txt = (%q, %v)", gotA, err)
	}
	if fi, err := os.Stat(filepath.Join(dest, "scripts", "run.sh")); err != nil || fi.Mode().Perm()&0o100 == 0 {
		t.Fatalf("untracked run.sh = (%v, %v)", fi, err)
	}
	if fi, err := os.Stat(filepath.Join(dest, "empty-sub")); err != nil || !fi.IsDir() {
		t.Fatalf("cwd subdir empty-sub missing: (%v, %v)", fi, err)
	}
	if gotOrigin := runGuestTestGit(t, dest, "remote", "get-url", "origin"); gotOrigin != "https://github.com/example/src.git" {
		t.Fatalf("origin = %q", gotOrigin)
	}
}

func TestApplyOneGuestSeedDefaultBranchMaster(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	// Determine what branch `git init` defaults to with HOME=/tmp (typically
	// "master", or "main" if /etc/gitconfig sets init.defaultBranch), and test
	// both "master" and that default branch explicitly so fetching into an
	// unborn matching branch can never regress.
	probe := t.TempDir()
	probeCmd := exec.Command("git", "init", "--quiet")
	probeCmd.Dir = probe
	probeCmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/tmp"}
	if out, err := probeCmd.CombinedOutput(); err != nil {
		t.Fatalf("git init probe: %v\n%s", err, out)
	}
	defBranch := runGuestTestGit(t, probe, "symbolic-ref", "--short", "HEAD")
	branches := []string{"master"}
	if defBranch != "" && defBranch != "master" {
		branches = append(branches, defBranch)
	}

	for _, branch := range branches {
		t.Run("branch_"+branch, func(t *testing.T) {
			tmp := t.TempDir()
			srcRepo := filepath.Join(tmp, "src")
			if err := os.MkdirAll(srcRepo, 0o700); err != nil {
				t.Fatal(err)
			}
			runGuestTestGit(t, srcRepo, "init", "-b", branch)
			if err := os.WriteFile(filepath.Join(srcRepo, "f.txt"), []byte("hello-"+branch+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			runGuestTestGit(t, srcRepo, "add", "f.txt")
			runGuestTestGit(t, srcRepo, "commit", "-m", "initial")
			head := runGuestTestGit(t, srcRepo, "rev-parse", "HEAD")

			stageDir := filepath.Join(tmp, "stage")
			if err := os.MkdirAll(stageDir, 0o700); err != nil {
				t.Fatal(err)
			}
			runGuestTestGit(t, srcRepo, "bundle", "create", filepath.Join(stageDir, "0.bundle"), "refs/heads/"+branch)

			dest := filepath.Join(tmp, "workspace")
			if err := os.MkdirAll(dest, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := applyOneGuestSeed(stageDir, dest, api.GuestSeedItem{
				Name:      "src",
				Branch:    branch,
				BundleRel: "0.bundle",
			}, false); err != nil {
				t.Fatalf("applyOneGuestSeed(%s): %v", branch, err)
			}
			if got := runGuestTestGit(t, dest, "rev-parse", "HEAD"); got != head {
				t.Fatalf("HEAD = %s, want %s", got, head)
			}
			if got := runGuestTestGit(t, dest, "symbolic-ref", "--short", "HEAD"); got != branch {
				t.Fatalf("branch = %q, want %q", got, branch)
			}
			if b, err := os.ReadFile(filepath.Join(dest, "f.txt")); err != nil || string(b) != "hello-"+branch+"\n" {
				t.Fatalf("f.txt = (%q, %v)", b, err)
			}
		})
	}
}
