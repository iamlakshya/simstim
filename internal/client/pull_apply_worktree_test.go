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

	"github.com/iamlakshya/simstim/internal/api"
)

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
	pullTestGit(t, remote, "config", "core.autocrlf", "false")
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", "a.txt")
	pullTestGit(t, remote, "commit", "-q", "-m", "base")
	pullTestGit(t, local, "clone", "-q", "-c", "core.autocrlf=false", remote, ".")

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
	pullTestGit(t, remote, "config", "core.autocrlf", "false")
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
	pullTestGit(t, local, "clone", "-q", "-c", "core.autocrlf=false", remote, ".")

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

	// Verify api.IsValidGitOID rejects flags and accepts valid 40/64 hex OIDs.
	if api.IsValidGitOID("--all") || api.IsValidGitOID("-n") || api.IsValidGitOID("not-hex") {
		t.Fatal("api.IsValidGitOID accepted non-OID input")
	}
	if !api.IsValidGitOID(strings.Repeat("a", 40)) || !api.IsValidGitOID(strings.Repeat("0", 64)) {
		t.Fatal("api.IsValidGitOID rejected valid hex OID")
	}
}

func TestPullBundleApplyUnstagedAndStagedLocalEdits(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	remote := t.TempDir()
	local := t.TempDir()
	pullTestGit(t, remote, "init", "-q", "-b", "main")
	pullTestGit(t, remote, "config", "core.autocrlf", "false")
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
	pullTestGit(t, local, "clone", "-q", "-c", "core.autocrlf=false", remote, ".")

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
