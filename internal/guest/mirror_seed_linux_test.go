//go:build linux

package guest

import (
	"encoding/json"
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
	err = applyOneGuestSeed(t.Context(), stageDir, dest, api.GuestSeedItem{
		Name:         "src",
		Branch:       "main",
		Origin:       "https://github.com/example/src.git",
		UserName:     "Dev",
		UserEmail:    "dev@example.com",
		BundleRel:    "0.bundle",
		PatchRel:     "0.patch",
		UntrackedRel: "untracked-0",
		CwdRel:       "empty-sub",
	}, false, nil)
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
			if err := applyOneGuestSeed(t.Context(), stageDir, dest, api.GuestSeedItem{
				Name:      "src",
				Branch:    branch,
				BundleRel: "0.bundle",
			}, false, nil); err != nil {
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

func TestApplySandboxedSeedStageDestGuestAndIdempotency(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	tmp := t.TempDir()
	srcRepo := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	runGuestTestGit(t, srcRepo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(srcRepo, ".gitignore"), []byte("*.ignored\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcRepo, "main.txt"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGuestTestGit(t, srcRepo, "add", ".gitignore", "main.txt")
	runGuestTestGit(t, srcRepo, "commit", "-m", "base")
	head := runGuestTestGit(t, srcRepo, "rev-parse", "HEAD")

	if err := os.WriteFile(filepath.Join(srcRepo, "main.txt"), []byte("dirty edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	stageDir := filepath.Join(tmp, "seed-stage")
	if err := os.MkdirAll(filepath.Join(stageDir, "untracked-0"), 0o700); err != nil {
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
	if err := os.WriteFile(filepath.Join(stageDir, "untracked-0", "extra.txt"), []byte("new file\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(tmp, "mounted-dest")
	if err := os.MkdirAll(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	plan := []api.GuestSeedItem{{
		Name:         "src",
		DestGuest:    dest,
		Branch:       "main",
		Origin:       "https://github.com/example/src.git",
		BundleRel:    "0.bundle",
		PatchRel:     "0.patch",
		UntrackedRel: "untracked-0",
		CwdRel:       "sub/deep",
	}}
	rawPlan, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "plan.json"), rawPlan, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := applySandboxedSeedStageWith(t.Context(), stageDir, "/unused-fallback", nil); err != nil {
		t.Fatalf("applySandboxedSeedStageWith: %v", err)
	}
	if got := runGuestTestGit(t, dest, "rev-parse", "HEAD"); got != head {
		t.Fatalf("HEAD = %s, want %s", got, head)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "main.txt")); err != nil || string(b) != "dirty edit\n" {
		t.Fatalf("main.txt = (%q, %v)", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "extra.txt")); err != nil || string(b) != "new file\n" {
		t.Fatalf("extra.txt = (%q, %v)", b, err)
	}
	if fi, err := os.Stat(filepath.Join(dest, "sub", "deep")); err != nil || !fi.IsDir() {
		t.Fatalf("cwd subdir missing: (%v, %v)", fi, err)
	}
	// Verify .gitignore rules survive extraction.
	if err := os.WriteFile(filepath.Join(dest, "scratch.ignored"), []byte("skip\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	status := runGuestTestGit(t, dest, "status", "--porcelain")
	if strings.Contains(status, "scratch.ignored") || !strings.Contains(status, "main.txt") || !strings.Contains(status, "extra.txt") {
		t.Fatalf("unexpected git status:\n%s", status)
	}

	// Second call must skip an already-seeded repo (preserves later edits).
	if err := os.WriteFile(filepath.Join(dest, "main.txt"), []byte("after-agent-edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := applySandboxedSeedStageWith(t.Context(), stageDir, "/unused-fallback", nil); err != nil {
		t.Fatalf("second applySandboxedSeedStageWith: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "main.txt")); err != nil || string(b) != "after-agent-edit\n" {
		t.Fatalf("second call overwrote workspace: (%q, %v)", b, err)
	}

	// Reject traversal in DestGuest.
	if _, err := resolveGuestSeedDest("/work", api.GuestSeedItem{DestGuest: "/work/../etc"}, false); err == nil {
		t.Fatal("expected traversal DestGuest to be refused")
	}
}

func TestEnsureGuestSeedSubdirChownsAllCreatedSegments(t *testing.T) {
	dest := t.TempDir()
	// Pre-create one parent directory to verify only newly created segments are chowned.
	if err := os.Mkdir(filepath.Join(dest, "existing"), 0o700); err != nil {
		t.Fatal(err)
	}

	var chowned []string
	oldHook := chownRootDirForAgentHook
	chownRootDirForAgentHook = func(_ *pinnedDir, rel string) error {
		chowned = append(chowned, rel)
		return nil
	}
	t.Cleanup(func() { chownRootDirForAgentHook = oldHook })

	if err := ensureGuestSeedSubdir(dest, "existing/sub/deep", true); err != nil {
		t.Fatalf("ensureGuestSeedSubdir: %v", err)
	}
	want := []string{"existing/sub", "existing/sub/deep"}
	if strings.Join(chowned, ",") != strings.Join(want, ",") {
		t.Fatalf("chowned segments = %v, want %v", chowned, want)
	}
}

func TestResolveGuestSeedDestChownsAllCreatedSegments(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "parent", "child")

	var chowned []string
	oldHook := chownRootDirForAgentHook
	chownRootDirForAgentHook = func(_ *pinnedDir, rel string) error {
		chowned = append(chowned, "/"+rel)
		return nil
	}
	t.Cleanup(func() { chownRootDirForAgentHook = oldHook })

	got, err := resolveGuestSeedDest("/work", api.GuestSeedItem{DestGuest: target}, true)
	if err != nil {
		t.Fatalf("resolveGuestSeedDest: %v", err)
	}
	if got != target {
		t.Fatalf("got = %q, want %q", got, target)
	}
	want := []string{filepath.Join(base, "parent"), target}
	if strings.Join(chowned, ",") != strings.Join(want, ",") {
		t.Fatalf("chowned paths = %v, want %v", chowned, want)
	}
}

func TestRunGuestSeedGitTracksManagedPID(t *testing.T) {
	if _, err := findGuestGit(); err != nil {
		t.Skip("git not installed")
	}
	r := &runner{managed: map[int]struct{}{}}
	var sawManaged bool
	var trackedPID int
	starter := func(cmd *exec.Cmd) (func(), error) {
		release, err := r.startManagedCmd(cmd)
		if err != nil {
			return nil, err
		}
		trackedPID = cmd.Process.Pid
		r.mu.Lock()
		_, sawManaged = r.managed[trackedPID]
		r.mu.Unlock()
		return release, nil
	}
	if err := runGuestSeedGit(t.Context(), t.TempDir(), false, starter, "init", "--quiet"); err != nil {
		t.Fatalf("runGuestSeedGit: %v", err)
	}
	if !sawManaged || trackedPID <= 0 {
		t.Fatalf("child pid was not tracked in r.managed during run: saw=%v pid=%d", sawManaged, trackedPID)
	}
	r.mu.Lock()
	_, stillManaged := r.managed[trackedPID]
	r.mu.Unlock()
	if stillManaged {
		t.Fatalf("child pid %d remained in r.managed after cmd.Wait", trackedPID)
	}
}

func TestSeedStageRetryAfterIncompleteFailureAndRefusesSymlinkIntoGit(t *testing.T) {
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
	if err := os.Symlink(".git", filepath.Join(srcRepo, "gitlink")); err != nil {
		t.Fatal(err)
	}
	runGuestTestGit(t, srcRepo, "add", "a.txt", "gitlink")
	runGuestTestGit(t, srcRepo, "commit", "-m", "init")

	// 1. Codex #9: failed patch leaves partial .git without completion marker;
	// fixing the patch and retrying must re-seed cleanly instead of skipping.
	stageDir := filepath.Join(tmp, "stage")
	if err := os.MkdirAll(filepath.Join(stageDir, "untracked-0"), 0o700); err != nil {
		t.Fatal(err)
	}
	runGuestTestGit(t, srcRepo, "bundle", "create", filepath.Join(stageDir, "0.bundle"), "refs/heads/main")
	patchFile := filepath.Join(stageDir, "0.patch")
	if err := os.WriteFile(patchFile, []byte("not a valid patch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "untracked-0", "extra.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(tmp, "dest")
	if err := os.MkdirAll(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	plan := []api.GuestSeedItem{{
		Name:         "src",
		DestGuest:    dest,
		Branch:       "main",
		Origin:       "https://github.com/example/src.git",
		BundleRel:    "0.bundle",
		PatchRel:     "0.patch",
		UntrackedRel: "untracked-0",
	}}
	rawPlan, _ := json.Marshal(plan)
	if err := os.WriteFile(filepath.Join(stageDir, "plan.json"), rawPlan, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := applySandboxedSeedStageWith(t.Context(), stageDir, "/unused", nil); err == nil {
		t.Fatal("first seed with bad patch unexpectedly succeeded")
	}
	// Replace bad patch with empty patch and retry.
	if err := os.WriteFile(patchFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := applySandboxedSeedStageWith(t.Context(), stageDir, "/unused", nil); err != nil {
		t.Fatalf("retry seed after incomplete failure: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "extra.txt")); err != nil || string(b) != "ok\n" {
		t.Fatalf("extra.txt after retry = (%q, %v), want ok", string(b), err)
	}

	// Verify the shared microVM retry loop (dropPrivs=true) also cleans
	// incomplete .git directories on retry and skips completed repositories.
	// Simulate non-root EUID so credential drop does not block access to the
	// test's temp dir when the test process itself runs as uid 0.
	origEUID := currentEUID
	currentEUID = func() int { return GuestAgentUID }
	t.Cleanup(func() { currentEUID = origEUID })
	destVM := filepath.Join(tmp, "dest-vm")
	if err := os.MkdirAll(destVM, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(patchFile, []byte("not a valid patch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vmItems := []api.GuestSeedItem{{
		Name:         "src",
		DestGuest:    destVM,
		Branch:       "main",
		Origin:       "https://github.com/example/src.git",
		BundleRel:    "0.bundle",
		PatchRel:     "0.patch",
		UntrackedRel: "untracked-0",
	}}
	if err := applyGuestSeedItems(t.Context(), stageDir, "/unused", vmItems, true, nil); err == nil {
		t.Fatal("first microVM seed with bad patch unexpectedly succeeded")
	}
	if err := os.WriteFile(patchFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := applyGuestSeedItems(t.Context(), stageDir, "/unused", vmItems, true, nil); err != nil {
		t.Fatalf("retry microVM seed after incomplete failure: %v", err)
	}
	// Completed seed must be skipped on subsequent pass without re-running remote add.
	if err := applyGuestSeedItems(t.Context(), stageDir, "/unused", vmItems, true, nil); err != nil {
		t.Fatalf("idempotent microVM seed pass failed: %v", err)
	}

	// 2. Agy #7: untracked file targeting checked-out symlink `gitlink -> .git`
	// must be refused instead of overwriting `.git/config`.
	stage2 := filepath.Join(tmp, "stage2")
	if err := os.MkdirAll(filepath.Join(stage2, "untracked-0", "gitlink"), 0o700); err != nil {
		t.Fatal(err)
	}
	runGuestTestGit(t, srcRepo, "bundle", "create", filepath.Join(stage2, "0.bundle"), "refs/heads/main")
	if err := os.WriteFile(filepath.Join(stage2, "untracked-0", "gitlink", "config"), []byte("[core]\nhooksPath=/evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dest2 := filepath.Join(tmp, "dest2")
	if err := os.MkdirAll(dest2, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := applyOneGuestSeed(t.Context(), stage2, dest2, api.GuestSeedItem{
		Name:         "src",
		Branch:       "main",
		BundleRel:    "0.bundle",
		UntrackedRel: "untracked-0",
	}, false, nil); err == nil {
		t.Fatal("applyOneGuestSeed followed tracked symlink into .git, want error")
	}
	cfgBytes, err := os.ReadFile(filepath.Join(dest2, ".git", "config"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfgBytes), "/evil") {
		t.Fatalf(".git/config was overwritten through tracked symlink:\n%s", string(cfgBytes))
	}
}
