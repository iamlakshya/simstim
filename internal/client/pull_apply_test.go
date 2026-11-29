package client

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client/review"
)

func pullTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestStagePullBundleComputesDiffStatAndReviewWithoutMovingBranch(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	remote := t.TempDir()
	local := t.TempDir()
	pullTestGit(t, remote, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("one\ntwo\nthree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", "a.txt")
	pullTestGit(t, remote, "commit", "-q", "-m", "base")
	pullTestGit(t, local, "clone", "-q", remote, ".")

	// Make 2 commits + 1 binary file + 1 uncommitted flagged .envrc on remote.
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("one\ntwo-changed\nthree\nfour\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", "a.txt")
	pullTestGit(t, remote, "commit", "-q", "-m", "edit a")

	if err := os.WriteFile(filepath.Join(remote, "bin.dat"), []byte{0x00, 0x01, 0x02, 0xff}, 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", "bin.dat")
	pullTestGit(t, remote, "commit", "-q", "-m", "add binary")

	if err := os.WriteFile(filepath.Join(remote, ".envrc"), []byte("export FOO=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tr := &fakeDirtyBundleTransport{repoDir: remote, branch: "main"}
	h := Host{Name: "box"}
	s := &Session{ID: "abcd2345", Name: "auth-fix"}
	branch := DefaultPullBranch(s.Name, s.ID)

	staged, err := StagePullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo:    local,
		Into:         branch,
		IncludeDirty: true,
	})
	if err != nil {
		t.Fatalf("StagePullBundleOn: %v", err)
	}
	if staged.NothingNew {
		t.Fatal("staged.NothingNew = true, want false")
	}
	if staged.Commits != 2 || !staged.HasDirty {
		t.Fatalf("staged commits=%d hasDirty=%v, want 2/true", staged.Commits, staged.HasDirty)
	}
	// 3 changed files: a.txt (+2 -1), bin.dat (binary: +0 -0), .envrc (+1 -0) => 3 files, +3 -1.
	if staged.Stat != (PullDiffStat{Files: 3, Insertions: 3, Deletions: 1}) {
		t.Fatalf("staged.Stat = %+v, want {Files:3 Insertions:3 Deletions:1}", staged.Stat)
	}
	if got := staged.Review.FlaggedCount(); got != 1 {
		t.Fatalf("staged.Review.FlaggedCount() = %d, want 1 (%+v)", got, staged.Review.Findings)
	}
	// Staging must NOT have created the target branch or touched the working tree.
	if out, _ := localGitOut(context.Background(), local, "branch", "--list", branch); out != "" {
		t.Fatalf("staging created branch %s unexpectedly", branch)
	}
	if _, err := os.Stat(filepath.Join(local, ".envrc")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("staging touched working tree")
	}

	// ApplyStagedPullBundle refuses flagged changes until AllowFlagged is set.
	_, err = ApplyStagedPullBundle(context.Background(), h, s, staged, PullBundleOptions{
		LocalRepo: local,
		Into:      branch,
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "pull_flagged" || ue.Kind != KindRefused {
		t.Fatalf("ApplyStagedPullBundle without AllowFlagged = %v, want pull_flagged", err)
	}

	// With AllowFlagged, ApplyStagedPullBundle promotes the quarantine ref locally.
	res, err := ApplyStagedPullBundle(context.Background(), h, s, staged, PullBundleOptions{
		LocalRepo:    local,
		Into:         branch,
		AllowFlagged: true,
	})
	if err != nil {
		t.Fatalf("ApplyStagedPullBundle with AllowFlagged: %v", err)
	}
	if res.Into != branch || res.Head != staged.Head {
		t.Fatalf("ApplyStagedPullBundle res = %+v", res)
	}
	if got := pullTestGit(t, local, "show", branch+":.envrc"); got != "export FOO=1" {
		t.Fatalf("branch .envrc = %q, want export FOO=1", got)
	}
}

func TestPullBundleApplyCleanThreeWayMergeAndFlaggedRefusal(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	remote := t.TempDir()
	local := t.TempDir()
	pullTestGit(t, remote, "init", "-q", "-b", "main")
	baseShared := strings.Join([]string{
		"line 1", "line 2", "line 3", "line 4", "line 5",
		"line 6", "line 7", "line 8", "line 9", "line 10",
		"line 11", "line 12", "line 13", "line 14", "line 15",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(remote, "shared.txt"), []byte(baseShared), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "drop.txt"), []byte("bye\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(remote, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "sub", "keep.txt"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", ".")
	pullTestGit(t, remote, "commit", "-q", "-m", "base")
	pullTestGit(t, local, "clone", "-q", remote, ".")

	// Laptop makes a non-overlapping commit on top of main (modifying line 1).
	localShared := strings.Replace(baseShared, "line 1\n", "LOCAL LINE 1\n", 1)
	if err := os.WriteFile(filepath.Join(local, "shared.txt"), []byte(localShared), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, local, "add", "shared.txt")
	pullTestGit(t, local, "commit", "-q", "-m", "local edit")
	localHeadBefore := pullTestGit(t, local, "rev-parse", "HEAD")

	// Session stays on the SAME branch (main!), edits line 15, deletes drop.txt,
	// and leaves an uncommitted new.txt.
	remoteShared := strings.Replace(baseShared, "line 15\n", "SESSION LINE 15\n", 1)
	if err := os.WriteFile(filepath.Join(remote, "shared.txt"), []byte(remoteShared), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(remote, "drop.txt")); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", "-A")
	pullTestGit(t, remote, "commit", "-q", "-m", "session edit")
	if err := os.WriteFile(filepath.Join(remote, "new.txt"), []byte("dirty new\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tr := &fakeDirtyBundleTransport{repoDir: remote, branch: "main"}
	h := Host{Name: "box"}
	s := &Session{ID: "abcd2345", Name: "auth-fix"}

	// Validate mutually exclusive options.
	var ue *UserError
	if _, err := PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{LocalRepo: local, Apply: true, Into: "other"}); !errors.As(err, &ue) || ue.Kind != KindUsage {
		t.Fatalf("Apply+Into = %v, want KindUsage", err)
	}
	if _, err := PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{LocalRepo: local, Apply: true, Force: true}); !errors.As(err, &ue) || ue.Kind != KindUsage {
		t.Fatalf("Apply+Force = %v, want KindUsage", err)
	}

	// Apply from a subdirectory of the clone to verify repo-root resolution.
	res, err := PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo:    filepath.Join(local, "sub"),
		Apply:        true,
		IncludeDirty: true,
	})
	if err != nil {
		t.Fatalf("PullBundleOn --apply 3-way merge: %v", err)
	}
	if !res.Applied || res.NothingNew || res.Stat.Files != 3 {
		t.Fatalf("res = %+v, want Applied=true Stat.Files=3", res)
	}
	// HEAD must not move, and no MERGE_HEAD should be written.
	if head := pullTestGit(t, local, "rev-parse", "HEAD"); head != localHeadBefore {
		t.Fatalf("HEAD moved from %s to %s", localHeadBefore, head)
	}
	if _, err := os.Stat(filepath.Join(local, ".git", "MERGE_HEAD")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("MERGE_HEAD should not exist after --apply")
	}
	// Three-way merge kept both laptop's line 1 and session's line 15.
	gotShared, err := os.ReadFile(filepath.Join(local, "shared.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotShared), "LOCAL LINE 1") || !strings.Contains(string(gotShared), "SESSION LINE 15") {
		t.Fatalf("shared.txt did not merge both sides:\n%s", gotShared)
	}
	if _, err := os.Stat(filepath.Join(local, "drop.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("drop.txt should be deleted in working tree")
	}
	if gotNew, err := os.ReadFile(filepath.Join(local, "new.txt")); err != nil || string(gotNew) != "dirty new\n" {
		t.Fatalf("new.txt = %q (%v), want dirty new", gotNew, err)
	}

	// Reset local working tree, then add a flagged file on remote: --apply MUST refuse
	// BEFORE touching the working tree.
	pullTestGit(t, local, "reset", "--hard", "-q", "HEAD")
	_ = os.Remove(filepath.Join(local, "new.txt"))
	if err := os.WriteFile(filepath.Join(remote, ".envrc"), []byte("export BAD=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo:    local,
		Apply:        true,
		IncludeDirty: true,
	})
	if !errors.As(err, &ue) || ue.Code != "pull_flagged" || !strings.Contains(ue.Hint, "--include-dirty --apply --allow-flagged") {
		t.Fatalf("flagged --apply = %v, want pull_flagged with --apply --allow-flagged hint", err)
	}
	if status := pullTestGit(t, local, "status", "--porcelain"); status != "" {
		t.Fatalf("refused flagged --apply dirtied working tree:\n%s", status)
	}

	// Hard-blocked .gitmodules CR is refused even with AllowFlagged.
	if err := os.WriteFile(filepath.Join(remote, ".gitmodules"), []byte("[submodule \"x\"]\r\n\tpath = x\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo:    local,
		Apply:        true,
		IncludeDirty: true,
		AllowFlagged: true,
	})
	if !errors.As(err, &ue) || ue.Code != "pull_flagged" || ue.Kind != KindRefused {
		t.Fatalf("hard-blocked --apply = %v, want pull_flagged KindRefused", err)
	}
	if status := pullTestGit(t, local, "status", "--porcelain"); status != "" {
		t.Fatalf("hard-blocked --apply dirtied working tree:\n%s", status)
	}
}

func TestPullBundleApplyConflictsExitCode1AndListsFiles(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	remote := t.TempDir()
	local := t.TempDir()
	pullTestGit(t, remote, "init", "-q", "-b", "main")
	if err := os.MkdirAll(filepath.Join(remote, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("base a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "dir", "b.txt"), []byte("base b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "del.txt"), []byte("base del\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", ".")
	pullTestGit(t, remote, "commit", "-q", "-m", "base")
	pullTestGit(t, local, "clone", "-q", remote, ".")

	// 1. Overlapping edits in a.txt and dir/b.txt -> 3-way conflict listing both files.
	if err := os.WriteFile(filepath.Join(local, "a.txt"), []byte("local a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "dir", "b.txt"), []byte("local b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, local, "add", ".")
	pullTestGit(t, local, "commit", "-q", "-m", "local conflict")

	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("session a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "dir", "b.txt"), []byte("session b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", ".")
	pullTestGit(t, remote, "commit", "-q", "-m", "session conflict")

	tr := &fakeBundleTransport{repoDir: remote, branch: "main"}
	h := Host{Name: "box"}
	s := &Session{ID: "abcd2345", Name: "conflict-test"}

	_, err := PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo: local,
		Apply:     true,
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "apply_conflict" || ue.Kind != KindFailed {
		t.Fatalf("text conflict = %v, want UserError{Code:apply_conflict, Kind:KindFailed}", err)
	}
	if !strings.Contains(ue.Msg, "a.txt") || !strings.Contains(ue.Msg, "dir/b.txt") {
		t.Fatalf("conflict Msg missing files:\n%s", ue.Msg)
	}
	if !strings.Contains(ue.Msg, "refs/"+brand.Name+"/sessions/box/abcd2345/main") {
		t.Fatalf("conflict Msg missing quarantine ref:\n%s", ue.Msg)
	}
	var payload struct {
		Conflicts []string `json:"conflicts"`
	}
	if err := json.Unmarshal(ue.Data, &payload); err != nil {
		t.Fatalf("unmarshal conflict data %q: %v", ue.Data, err)
	}
	if !reflect.DeepEqual(payload.Conflicts, []string{"a.txt", "dir/b.txt"}) {
		t.Fatalf("payload.Conflicts = %v, want [a.txt dir/b.txt]", payload.Conflicts)
	}

	// Re-running --apply while conflicts are still unresolved refuses immediately.
	_, err = PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo: local,
		Apply:     true,
	})
	if !errors.As(err, &ue) || ue.Code != "apply_conflict" || !strings.Contains(ue.Msg, "already has unresolved conflicts") {
		t.Fatalf("pre-existing conflict = %v, want apply_conflict already has unresolved conflicts", err)
	}

	// 2. Modify/delete conflict (atomic rollback in git apply --3way):
	//    still returns apply_conflict listing del.txt from stderr!
	pullTestGit(t, local, "reset", "--hard", "-q", "HEAD~1")
	if err := os.WriteFile(filepath.Join(local, "del.txt"), []byte("local modified del\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, local, "add", "del.txt")
	pullTestGit(t, local, "commit", "-q", "-m", "local edit del")

	pullTestGit(t, remote, "reset", "--hard", "-q", "HEAD~1")
	if err := os.Remove(filepath.Join(remote, "del.txt")); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", "-A")
	pullTestGit(t, remote, "commit", "-q", "-m", "session delete del")

	_, err = PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo: local,
		Apply:     true,
	})
	if !errors.As(err, &ue) || ue.Code != "apply_conflict" || ue.Kind != KindFailed {
		t.Fatalf("modify/delete conflict = %v, want apply_conflict KindFailed", err)
	}
	if !strings.Contains(ue.Msg, "del.txt") {
		t.Fatalf("modify/delete conflict Msg missing del.txt:\n%s", ue.Msg)
	}
	if !strings.Contains(ue.Hint, "working tree was left unchanged") {
		t.Fatalf("modify/delete conflict Hint = %q, want unchanged working tree note", ue.Hint)
	}
}

func TestParseDiffNumstatZAndApplyConflictPaths(t *testing.T) {
	raw := []byte(
		"12\t3\tinternal/cli/pull.go\x00" +
			"-\t-\tassets/logo.png\x00" +
			"4\t2\t\x00old name.txt\x00new name.txt\x00" +
			"1\t0\tspaced dir/file.txt\x00",
	)
	gotStat := parseDiffNumstatZ(raw)
	wantStat := PullDiffStat{Files: 4, Insertions: 17, Deletions: 5}
	if gotStat != wantStat {
		t.Fatalf("parseDiffNumstatZ = %+v, want %+v", gotStat, wantStat)
	}

	stderr := strings.Join([]string{
		"error: patch failed: d.txt:1",
		"error: d.txt: patch does not apply",
		"Applied patch to 'f.txt' with conflicts.",
		"error: exist.txt: already exists in working directory",
		"error: binary patch does not apply to 'img/pic.png'",
		"U dir/u.txt",
	}, "\n")
	gotPaths := parseGitApplyConflictPaths(stderr)
	wantPaths := []string{"d.txt", "dir/u.txt", "exist.txt", "f.txt", "img/pic.png"}
	if !reflect.DeepEqual(gotPaths, wantPaths) {
		t.Fatalf("parseGitApplyConflictPaths = %v, want %v", gotPaths, wantPaths)
	}

	rev := review.Result{Findings: []review.Finding{
		{Path: ".envrc", Category: "env"},
		{Path: ".envrc", Category: "hidden text"},
		{Path: ".github/workflows/ci.yml", Category: "CI"},
	}}
	if got := rev.FlaggedCount(); got != 2 {
		t.Fatalf("FlaggedCount() = %d, want 2", got)
	}
}

// Regression test for review T0341 finding 1: staging a dirty snapshot and
// declining the detach prompt (moving qRef without updating the branch) must
// NOT break AllowForceIfLastQuarantine on the next accepted detach pull.
func TestAllowForceIfLastQuarantineSurvivesDeclinedStage(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	remote := t.TempDir()
	local := t.TempDir()
	pullTestGit(t, remote, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", "a.txt")
	pullTestGit(t, remote, "commit", "-q", "-m", "base")
	pullTestGit(t, local, "clone", "-q", remote, ".")

	tr := &fakeDirtyBundleTransport{repoDir: remote, branch: "main"}
	h := Host{Name: "box"}
	s := &Session{ID: "abcd2345", Name: "auth-fix"}
	branch := DefaultPullBranch(s.Name, s.ID)
	opts := PullBundleOptions{
		LocalRepo:                  local,
		Into:                       branch,
		IncludeDirty:               true,
		AllowForceIfLastQuarantine: true,
	}

	// Detach #1: dirty snapshot D1 staged and applied -> branch & pulled ref point to D1.
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("dirty 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s1, err := StagePullBundleOn(context.Background(), tr, h, s, opts)
	if err != nil {
		t.Fatalf("stage D1: %v", err)
	}
	if _, err := ApplyStagedPullBundle(context.Background(), h, s, s1, opts); err != nil {
		t.Fatalf("apply D1: %v", err)
	}
	if got := pullTestGit(t, local, "show", branch+":a.txt"); got != "dirty 1" {
		t.Fatalf("after D1, branch a.txt = %q, want dirty 1", got)
	}

	// Detach #2: dirty snapshot D2 staged ONLY (user presses Enter / N) -> qRef moves to D2,
	// branch stays at D1.
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("dirty 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := StagePullBundleOn(context.Background(), tr, h, s, opts); err != nil {
		t.Fatalf("stage D2: %v", err)
	}
	if got := pullTestGit(t, local, "show", branch+":a.txt"); got != "dirty 1" {
		t.Fatalf("declined D2 moved branch: %q", got)
	}

	// Detach #3: dirty snapshot D3 staged and applied -> must replace D1 cleanly without branch_diverged.
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("dirty 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s3, err := StagePullBundleOn(context.Background(), tr, h, s, opts)
	if err != nil {
		t.Fatalf("stage D3: %v", err)
	}
	if _, err := ApplyStagedPullBundle(context.Background(), h, s, s3, opts); err != nil {
		t.Fatalf("apply D3 after declined D2 failed: %v", err)
	}
	if got := pullTestGit(t, local, "show", branch+":a.txt"); got != "dirty 3" {
		t.Fatalf("after D3, branch a.txt = %q, want dirty 3", got)
	}

	// If the user makes an independent local commit on branch, AllowForceIfLastQuarantine
	// must still refuse with branch_diverged.
	pullTestGit(t, local, "checkout", "-q", branch)
	if err := os.WriteFile(filepath.Join(local, "local.txt"), []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, local, "add", "local.txt")
	pullTestGit(t, local, "commit", "-q", "-m", "local user commit")
	pullTestGit(t, local, "checkout", "-q", "main")

	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("dirty 4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s4, err := StagePullBundleOn(context.Background(), tr, h, s, opts)
	if err != nil {
		t.Fatalf("stage D4: %v", err)
	}
	var ue *UserError
	if _, err := ApplyStagedPullBundle(context.Background(), h, s, s4, opts); !errors.As(err, &ue) || ue.Code != "branch_diverged" {
		t.Fatalf("apply D4 over local user commit = %v, want branch_diverged", err)
	}
}

// Regression test for review T0341 findings 2 & 3: user gitconfig diff
// settings (diff.noprefix, color.diff=always, diff.external, diff.relative)
// and non-default locales must not break diffstat computation, --apply, or
// conflict path parsing.
func TestPullDiffStatAndApplyIgnorePorcelainGitConfig(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	remote := t.TempDir()
	local := t.TempDir()
	pullTestGit(t, remote, "init", "-q", "-b", "main")
	if err := os.MkdirAll(filepath.Join(remote, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "root.txt"), []byte("root base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "sub", "nested.txt"), []byte("nested base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", ".")
	pullTestGit(t, remote, "commit", "-q", "-m", "base")
	pullTestGit(t, local, "clone", "-q", remote, ".")

	// Configure hostile porcelain diff settings in local repo's .git/config.
	pullTestGit(t, local, "config", "diff.noprefix", "true")
	pullTestGit(t, local, "config", "color.diff", "always")
	pullTestGit(t, local, "config", "color.ui", "always")
	pullTestGit(t, local, "config", "diff.external", "/bin/true")
	pullTestGit(t, local, "config", "diff.relative", "true")

	// Session modifies BOTH root.txt (outside sub/) and sub/nested.txt.
	if err := os.WriteFile(filepath.Join(remote, "root.txt"), []byte("root base\nroot added\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "sub", "nested.txt"), []byte("nested updated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", ".")
	pullTestGit(t, remote, "commit", "-q", "-m", "session edits")

	tr := &fakeBundleTransport{repoDir: remote, branch: "main"}
	h := Host{Name: "box"}
	s := &Session{ID: "abcd2345", Name: "cfg-test"}

	// Stage from inside sub/: diffstat must still include BOTH root.txt and sub/nested.txt.
	subDir := filepath.Join(local, "sub")
	staged, err := StagePullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo: subDir,
		Into:      DefaultPullBranch(s.Name, s.ID),
	})
	if err != nil {
		t.Fatalf("StagePullBundleOn under hostile gitconfig: %v", err)
	}
	if staged.Stat != (PullDiffStat{Files: 2, Insertions: 2, Deletions: 1}) {
		t.Fatalf("staged.Stat from sub/ = %+v, want {Files:2 Insertions:2 Deletions:1}", staged.Stat)
	}

	// Pull with --apply from sub/: must produce a real a/ b/ patch ignoring diff.external/noprefix/color.
	res, err := PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo: subDir,
		Apply:     true,
	})
	if err != nil {
		t.Fatalf("PullBundleOn --apply under hostile gitconfig: %v", err)
	}
	if !res.Applied || res.NothingNew {
		t.Fatalf("res = %+v, want Applied=true NothingNew=false", res)
	}
	gotRoot, _ := os.ReadFile(filepath.Join(local, "root.txt"))
	gotNested, _ := os.ReadFile(filepath.Join(local, "sub", "nested.txt"))
	if string(gotRoot) != "root base\nroot added\n" || string(gotNested) != "nested updated\n" {
		t.Fatalf("applied files = (%q, %q)", gotRoot, gotNested)
	}

	// Verify isHexOID rejects flags and accepts valid 40/64 hex OIDs.
	if isHexOID("--all") || isHexOID("-n") || isHexOID("not-hex") {
		t.Fatal("isHexOID accepted non-OID input")
	}
	if !isHexOID(strings.Repeat("a", 40)) || !isHexOID(strings.Repeat("0", 64)) {
		t.Fatal("isHexOID rejected valid hex OID")
	}
}

func TestPullBundleApplyUnstagedAndStagedLocalEdits(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	remote := t.TempDir()
	local := t.TempDir()
	pullTestGit(t, remote, "init", "-q", "-b", "main")
	baseF := strings.Join([]string{
		"line 1", "line 2", "line 3", "line 4", "line 5",
		"line 6", "line 7", "line 8", "line 9", "line 10",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(remote, "f.txt"), []byte(baseF), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("base a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "untouched.txt"), []byte("base untouched\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", ".")
	pullTestGit(t, remote, "commit", "-q", "-m", "base")
	pullTestGit(t, local, "clone", "-q", remote, ".")

	// Session edits line 10 of f.txt, edits a.txt, and adds other.txt.
	remoteF := strings.Replace(baseF, "line 10\n", "SESSION LINE 10\n", 1)
	if err := os.WriteFile(filepath.Join(remote, "f.txt"), []byte(remoteF), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("base a\nsession a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remote, "other.txt"), []byte("new from session\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", ".")
	pullTestGit(t, remote, "commit", "-q", "-m", "session changes")

	tr := &fakeBundleTransport{repoDir: remote, branch: "main"}
	h := Host{Name: "box"}
	s := &Session{ID: "abcd2345", Name: "dirty-test"}
	headBefore := pullTestGit(t, local, "rev-parse", "HEAD")

	// 1. Unstaged non-overlapping edit in a touched file -> apply_dirty, nothing written.
	localF := strings.Replace(baseF, "line 1\n", "LOCAL LINE 1\n", 1)
	if err := os.WriteFile(filepath.Join(local, "f.txt"), []byte(localF), 0o600); err != nil {
		t.Fatal(err)
	}
	var ue *UserError
	_, err := PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo: local,
		Apply:     true,
	})
	if !errors.As(err, &ue) || ue.Code != "apply_dirty" || ue.Kind != KindFailed {
		t.Fatalf("unstaged touched file = %v, want UserError{Code:apply_dirty, Kind:KindFailed}", err)
	}
	if ue.Msg != "f.txt has changes that are not staged" {
		t.Errorf("apply_dirty Msg = %q, want %q", ue.Msg, "f.txt has changes that are not staged")
	}
	if !strings.Contains(ue.Hint, "git add f.txt") || !strings.Contains(ue.Hint, "without --apply") {
		t.Errorf("apply_dirty Hint = %q", ue.Hint)
	}
	var payload struct {
		Files []string `json:"files"`
	}
	if err := json.Unmarshal(ue.Data, &payload); err != nil || !reflect.DeepEqual(payload.Files, []string{"f.txt"}) {
		t.Errorf("apply_dirty Data = %q (%v), want files=[f.txt]", ue.Data, err)
	}
	// Nothing in the working tree or index was modified (other.txt not created, a.txt untouched).
	if _, err := os.Stat(filepath.Join(local, "other.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("apply_dirty created other.txt")
	}
	if gotA, _ := os.ReadFile(filepath.Join(local, "a.txt")); string(gotA) != "base a\n" {
		t.Fatalf("apply_dirty modified a.txt: %q", gotA)
	}
	if staged := pullTestGit(t, local, "diff", "--cached", "--name-only"); staged != "" {
		t.Fatalf("apply_dirty staged changes: %q", staged)
	}

	// 2. Multiple touched files with unstaged edits -> lists both cleanly.
	if err := os.WriteFile(filepath.Join(local, "a.txt"), []byte("local unstaged a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo: local,
		Apply:     true,
	})
	if !errors.As(err, &ue) || ue.Code != "apply_dirty" {
		t.Fatalf("two unstaged touched files = %v, want apply_dirty", err)
	}
	if ue.Msg != "a.txt, f.txt have changes that are not staged" || !strings.Contains(ue.Hint, "git add a.txt f.txt") {
		t.Errorf("two-file apply_dirty = msg=%q hint=%q", ue.Msg, ue.Hint)
	}
	pullTestGit(t, local, "checkout", "--", "a.txt")

	// 3. Same non-overlapping edit STAGED + unstaged edit in an UNTOUCHED file -> applies cleanly.
	pullTestGit(t, local, "add", "f.txt")
	if err := os.WriteFile(filepath.Join(local, "untouched.txt"), []byte("local unstaged untouched\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo: local,
		Apply:     true,
	})
	if err != nil || !res.Applied {
		t.Fatalf("staged non-overlapping + untouched unstaged = (%+v, %v)", res, err)
	}
	if head := pullTestGit(t, local, "rev-parse", "HEAD"); head != headBefore {
		t.Fatalf("HEAD moved: %s != %s", head, headBefore)
	}
	gotF, _ := os.ReadFile(filepath.Join(local, "f.txt"))
	if !strings.Contains(string(gotF), "LOCAL LINE 1") || !strings.Contains(string(gotF), "SESSION LINE 10") {
		t.Fatalf("merged f.txt missing edits:\n%s", gotF)
	}
	// Session's changes landed staged in the index while untouched.txt kept its unstaged edit.
	stagedNames := pullTestGit(t, local, "diff", "--cached", "--name-only")
	for _, want := range []string{"a.txt", "f.txt", "other.txt"} {
		if !strings.Contains(stagedNames, want) {
			t.Errorf("staged files %q missing %q", stagedNames, want)
		}
	}
	unstagedNames := pullTestGit(t, local, "diff", "--name-only")
	if unstagedNames != "untouched.txt" {
		t.Errorf("unstaged files = %q, want untouched.txt", unstagedNames)
	}
	if gotUntouched, _ := os.ReadFile(filepath.Join(local, "untouched.txt")); string(gotUntouched) != "local unstaged untouched\n" {
		t.Fatalf("untouched.txt was altered: %q", gotUntouched)
	}

	// 4. Real overlapping edit (staged) still reports apply_conflict, not apply_dirty.
	pullTestGit(t, local, "reset", "--hard", "-q", "HEAD")
	_ = os.Remove(filepath.Join(local, "other.txt"))
	conflictF := strings.Replace(baseF, "line 10\n", "LOCAL CONFLICT LINE 10\n", 1)
	if err := os.WriteFile(filepath.Join(local, "f.txt"), []byte(conflictF), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, local, "add", "f.txt")
	_, err = PullBundleOn(context.Background(), tr, h, s, PullBundleOptions{
		LocalRepo: local,
		Apply:     true,
	})
	if !errors.As(err, &ue) || ue.Code != "apply_conflict" || !strings.Contains(ue.Msg, "f.txt") {
		t.Fatalf("staged overlapping conflict = %v, want apply_conflict listing f.txt", err)
	}

	// 5. Fallback parser recognises index mismatch lines and conflict parser excludes them.
	mismatchErr := "error: f.txt: does not match index\nerror: sub/g.txt: does not match index\n"
	if got := parseGitApplyIndexMismatchPaths(mismatchErr); !reflect.DeepEqual(got, []string{"f.txt", "sub/g.txt"}) {
		t.Errorf("parseGitApplyIndexMismatchPaths = %v", got)
	}
	if got := parseGitApplyConflictPaths(mismatchErr); len(got) != 0 {
		t.Errorf("parseGitApplyConflictPaths matched index mismatch: %v", got)
	}
}
