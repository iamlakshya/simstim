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
	pullTestGit(t, remote, "config", "core.autocrlf", "false")
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("one\ntwo\nthree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", "a.txt")
	pullTestGit(t, remote, "commit", "-q", "-m", "base")
	pullTestGit(t, local, "clone", "-q", "-c", "core.autocrlf=false", remote, ".")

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
	pullTestGit(t, remote, "config", "core.autocrlf", "false")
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
	pullTestGit(t, local, "clone", "-q", "-c", "core.autocrlf=false", remote, ".")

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
	pullTestGit(t, remote, "config", "core.autocrlf", "false")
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
	pullTestGit(t, local, "clone", "-q", "-c", "core.autocrlf=false", remote, ".")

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

// PullBundleOn --apply follows the laptop repo's core.autocrlf setting (just
// like git apply/merge), so a Windows laptop with core.autocrlf=true and CRLF
// working-tree files merges cleanly without false apply_dirty errors and keeps
// CRLF in the working tree while staging LF in the index.
func TestPullBundleApplyHonoursCoreAutoCRLFTrue(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	remote := t.TempDir()
	local := t.TempDir()
	pullTestGit(t, remote, "init", "-q", "-b", "main")
	pullTestGit(t, remote, "config", "core.autocrlf", "false")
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
	pullTestGit(t, remote, "add", ".")
	pullTestGit(t, remote, "commit", "-q", "-m", "base")

	// Simulate a Windows laptop clone where core.autocrlf=true writes CRLF to disk.
	pullTestGit(t, local, "clone", "-q", "-c", "core.autocrlf=true", remote, ".")
	if gotDrop, err := os.ReadFile(filepath.Join(local, "drop.txt")); err != nil || string(gotDrop) != "bye\r\n" {
		t.Fatalf("cloned drop.txt with core.autocrlf=true = %q (%v), want CRLF", gotDrop, err)
	}

	// Laptop commits a non-overlapping CRLF edit on line 1.
	localShared := strings.ReplaceAll(strings.Replace(baseShared, "line 1\n", "LOCAL LINE 1\n", 1), "\n", "\r\n")
	if err := os.WriteFile(filepath.Join(local, "shared.txt"), []byte(localShared), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, local, "add", "shared.txt")
	pullTestGit(t, local, "commit", "-q", "-m", "local crlf edit")

	// Linux session commits LF changes: edits line 15, deletes drop.txt, adds new.txt.
	remoteShared := strings.Replace(baseShared, "line 15\n", "SESSION LINE 15\n", 1)
	if err := os.WriteFile(filepath.Join(remote, "shared.txt"), []byte(remoteShared), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(remote, "drop.txt")); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", "-A")
	pullTestGit(t, remote, "commit", "-q", "-m", "session lf edit")
	if err := os.WriteFile(filepath.Join(remote, "new.txt"), []byte("dirty new\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tr := &fakeDirtyBundleTransport{repoDir: remote, branch: "main"}
	res, err := PullBundleOn(context.Background(), tr, Host{Name: "box"}, &Session{ID: "abcd2345", Name: "crlf-test"}, PullBundleOptions{
		LocalRepo:    local,
		Apply:        true,
		IncludeDirty: true,
	})
	if err != nil {
		t.Fatalf("PullBundleOn --apply under core.autocrlf=true: %v", err)
	}
	if !res.Applied || res.NothingNew {
		t.Fatalf("res = %+v, want Applied=true NothingNew=false", res)
	}
	gotShared, err := os.ReadFile(filepath.Join(local, "shared.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotShared), "LOCAL LINE 1\r\n") || !strings.Contains(string(gotShared), "SESSION LINE 15\r\n") {
		t.Fatalf("merged shared.txt under core.autocrlf=true = %q, want both edits with CRLF", gotShared)
	}
	if _, err := os.Stat(filepath.Join(local, "drop.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("drop.txt was not deleted under core.autocrlf=true: %v", err)
	}
	if gotNew, err := os.ReadFile(filepath.Join(local, "new.txt")); err != nil || string(gotNew) != "dirty new\r\n" {
		t.Fatalf("new.txt under core.autocrlf=true = %q (%v), want CRLF", gotNew, err)
	}
	if unstaged := pullTestGit(t, local, "diff", "--name-only"); unstaged != "" {
		t.Fatalf("applied changes left unstaged CRLF diff: %q", unstaged)
	}
}
