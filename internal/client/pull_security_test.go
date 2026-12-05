package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client/review"
)

type rawBundleTransport struct {
	payload []byte
	waitErr error
	stderr  string
}

func (r *rawBundleTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("unused")
}

func (r *rawBundleTransport) ReachHint() string { return "check host" }

func (r *rawBundleTransport) Start(_ context.Context, _ string) (Proc, error) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	p := &rawBundleProc{inW: inW, outR: outR, done: make(chan error, 1), stderr: r.stderr}
	go func() {
		defer outW.Close()
		_, _ = io.Copy(io.Discard, inR)
		_ = inR.Close()
		_, _ = outW.Write(r.payload)
		p.done <- r.waitErr
	}()
	return p, nil
}

type rawBundleProc struct {
	inW    *io.PipeWriter
	outR   *io.PipeReader
	done   chan error
	stderr string
}

func (p *rawBundleProc) Stdin() io.WriteCloser { return p.inW }
func (p *rawBundleProc) Stdout() io.Reader     { return p.outR }
func (p *rawBundleProc) Wait() error           { return <-p.done }
func (p *rawBundleProc) Kill()                 { _ = p.inW.Close(); _ = p.outR.Close() }
func (p *rawBundleProc) Stderr() string        { return p.stderr }

func TestApplyStagedPullUsesImmutableHeadAndUniqueQuarantineRef(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	tmp := t.TempDir()
	remote := filepath.Join(tmp, "remote")
	local := filepath.Join(tmp, "local")
	if err := os.MkdirAll(remote, 0o700); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", ".")
	pullTestGit(t, remote, "commit", "-m", "base")
	pullTestGit(t, tmp, "clone", remote, local)

	pullTestGit(t, remote, "checkout", "-b", "feat")
	if err := os.WriteFile(filepath.Join(remote, "good.txt"), []byte("clean\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, remote, "add", ".")
	pullTestGit(t, remote, "commit", "-m", "clean")

	h := Host{Name: "box"}
	s := &Session{ID: "abcd2345"}
	tr := &fakeBundleTransport{repoDir: remote, branch: "feat"}
	staged1, err := StagePullBundleOn(context.Background(), tr, h, s, PullBundleOptions{LocalRepo: local})
	if err != nil {
		t.Fatalf("StagePullBundleOn 1: %v", err)
	}
	staged2, err := StagePullBundleOn(context.Background(), tr, h, s, PullBundleOptions{LocalRepo: local})
	if err != nil {
		t.Fatalf("StagePullBundleOn 2: %v", err)
	}
	if staged1.QuarantineRef == staged2.QuarantineRef {
		t.Fatalf("consecutive stages reused the same quarantine ref %q", staged1.QuarantineRef)
	}

	// Create an unreviewed commit in local and overwrite staged1.QuarantineRef to point to it.
	pullTestGit(t, local, "checkout", "-b", "evil")
	if err := os.MkdirAll(filepath.Join(local, ".github", "workflows"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, ".github", "workflows", "pwn.yml"), []byte("name: pwn\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, local, "add", ".")
	pullTestGit(t, local, "commit", "-m", "evil")
	evilSHA := pullTestGit(t, local, "rev-parse", "HEAD")
	pullTestGit(t, local, "checkout", "main")
	pullTestGit(t, local, "branch", "-D", "evil")
	pullTestGit(t, local, "update-ref", staged1.QuarantineRef, evilSHA)

	res, err := ApplyStagedPullBundle(context.Background(), h, s, staged1, PullBundleOptions{LocalRepo: local})
	if err != nil {
		t.Fatalf("ApplyStagedPullBundle: %v", err)
	}
	if res.Head != staged1.Head {
		t.Fatalf("promoted %s, want reviewed staged.Head %s (evil was %s)", res.Head, staged1.Head, evilSHA)
	}
	gotBranch := pullTestGit(t, local, "rev-parse", "refs/heads/feat")
	if gotBranch != staged1.Head {
		t.Fatalf("refs/heads/feat = %s, want reviewed %s", gotBranch, staged1.Head)
	}
}

func TestPullRefusesBranchCheckedOutInLinkedWorktree(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	tmp := t.TempDir()
	local := filepath.Join(tmp, "local")
	wt := filepath.Join(tmp, "wt")
	if err := os.MkdirAll(local, 0o700); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, local, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(local, "a.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, local, "add", ".")
	pullTestGit(t, local, "commit", "-m", "v1")
	pullTestGit(t, local, "worktree", "add", "-b", "feat", wt)

	pullTestGit(t, local, "checkout", "-b", "other")
	if err := os.WriteFile(filepath.Join(local, "a.txt"), []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, local, "add", ".")
	pullTestGit(t, local, "commit", "-m", "v2")
	newSHA := pullTestGit(t, local, "rev-parse", "HEAD")
	pullTestGit(t, local, "checkout", "main")

	// validatePullHeader refuses target checked out in linked worktree.
	hdr := &api.PullBundleHeader{Repo: &api.RepoInfo{Branch: "feat"}}
	_, _, _, err := validatePullHeader(context.Background(), PullBundleOptions{LocalRepo: local}, Host{Name: "box"}, hdr)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "branch_checked_out" {
		t.Fatalf("validatePullHeader on linked worktree = %v, want branch_checked_out", err)
	}

	// applyPulledBranch also re-checks linked worktrees immediately before update-ref.
	_, _, err = applyPulledBranch(context.Background(), PullBundleOptions{LocalRepo: local}, Host{Name: "box"}, "abcd2345", "feat", "feat", newSHA, nil)
	if !errors.As(err, &ue) || ue.Code != "branch_checked_out" {
		t.Fatalf("applyPulledBranch on linked worktree = %v, want branch_checked_out", err)
	}

	// Worktree-enumeration errors (e.g. cancelled ctx or non-repo dir) must fail
	// closed instead of silently approving a branch checked out elsewhere.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := checkBranchNotCheckedOut(cctx, local, "feat"); !errors.Is(err, context.Canceled) {
		t.Fatalf("checkBranchNotCheckedOut cancelled = %v, want context.Canceled", err)
	}
	if err := checkBranchNotCheckedOut(context.Background(), t.TempDir(), "feat"); err == nil {
		t.Fatal("checkBranchNotCheckedOut succeeded when git worktree list failed")
	}
}

func TestFetchBundleStreamBoundsHeaderChecksSizeAndWaitError(t *testing.T) {
	h := Host{Name: "box"}
	s := &Session{ID: "abcd2345"}

	// 1. Oversized header without newline -> protocol error.
	oversized := strings.Repeat("x", pullHeaderMaxBytes+1024)
	_, _, err := fetchBundleStream(context.Background(), &rawBundleTransport{payload: []byte(oversized)}, h, s, api.PullBundleArgs{MaxBytes: 1024})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "protocol" {
		t.Fatalf("oversized header err = %v, want protocol UserError", err)
	}

	// 2. Truncated bundle (actual bytes < hdr.Size) -> ssh_failed error.
	hdrBytes, _ := json.Marshal(api.PullBundleHeader{
		Repo: &api.RepoInfo{Branch: "main"},
		Head: strings.Repeat("a", 40),
		Size: 100,
	})
	truncPayload := append(append(hdrBytes, '\n'), []byte("short")...)
	_, tmpPath, err := fetchBundleStream(context.Background(), &rawBundleTransport{payload: truncPayload}, h, s, api.PullBundleArgs{MaxBytes: 1024})
	if !errors.As(err, &ue) || ue.Code != "ssh_failed" {
		t.Fatalf("truncated bundle err = %v, want ssh_failed", err)
	}
	if tmpPath != "" {
		t.Errorf("expected empty tmpPath on truncated bundle, got %q", tmpPath)
	}

	// 3. Non-zero proc.Wait after full bytes -> ssh_failed error.
	fullPayload := append(append(hdrBytes, '\n'), make([]byte, 100)...)
	_, tmpPath, err = fetchBundleStream(context.Background(), &rawBundleTransport{
		payload: fullPayload,
		waitErr: errors.New("exit status 255"),
		stderr:  "ssh connection dropped",
	}, h, s, api.PullBundleArgs{MaxBytes: 1024})
	if !errors.As(err, &ue) || ue.Code != "ssh_failed" || !strings.Contains(ue.Msg, "ssh connection dropped") {
		t.Fatalf("wait error = %v, want ssh_failed with stderr", err)
	}
	if tmpPath != "" {
		t.Errorf("expected empty tmpPath on wait error, got %q", tmpPath)
	}

	// 4. Cancelled ctx during short-read EOF or read error returns ctx.Err() instead of ssh_failed/save bundle.
	cctx, cancel := context.WithCancel(context.Background())
	trShort := &cancelMidStreamTransport{
		hdr:    hdrBytes,
		chunk:  []byte("short"),
		cancel: cancel,
	}
	_, tmpPath, err = fetchBundleStream(cctx, trShort, h, s, api.PullBundleArgs{MaxBytes: 1024})
	if !errors.Is(err, context.Canceled) || tmpPath != "" {
		t.Fatalf("cancelled short-read = (%q, %v), want empty path + context.Canceled", tmpPath, err)
	}

	cctx2, cancel2 := context.WithCancel(context.Background())
	trErr := &cancelMidStreamTransport{
		hdr:     hdrBytes,
		chunk:   []byte("short"),
		readErr: errors.New("broken pipe"),
		cancel:  cancel2,
	}
	_, tmpPath, err = fetchBundleStream(cctx2, trErr, h, s, api.PullBundleArgs{MaxBytes: 1024})
	if !errors.Is(err, context.Canceled) || tmpPath != "" {
		t.Fatalf("cancelled read-error = (%q, %v), want empty path + context.Canceled", tmpPath, err)
	}

	cctx3, cancel3 := context.WithCancel(context.Background())
	cancel3()
	trStdin := &cancelMidStreamTransport{closeStdin: true}
	_, tmpPath, err = fetchBundleStream(cctx3, trStdin, h, s, api.PullBundleArgs{MaxBytes: 1024})
	if !errors.Is(err, context.Canceled) || tmpPath != "" {
		t.Fatalf("cancelled stdin write = (%q, %v), want empty path + context.Canceled", tmpPath, err)
	}
}

type cancelMidStreamTransport struct {
	hdr        []byte
	chunk      []byte
	readErr    error
	cancel     context.CancelFunc
	closeStdin bool
}

func (t *cancelMidStreamTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("unused")
}
func (t *cancelMidStreamTransport) ReachHint() string { return "check host" }
func (t *cancelMidStreamTransport) Start(_ context.Context, _ string) (Proc, error) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	p := &rawBundleProc{inW: inW, outR: outR, done: make(chan error, 1)}
	if t.closeStdin {
		_ = inR.Close()
		_ = outW.Close()
		p.done <- nil
		return p, nil
	}
	go func() {
		_, _ = io.Copy(io.Discard, inR)
		_ = inR.Close()
		_, _ = outW.Write(append(append([]byte(nil), t.hdr...), '\n'))
		_, _ = outW.Write(t.chunk)
		if t.cancel != nil {
			t.cancel()
		}
		if t.readErr != nil {
			_ = outW.CloseWithError(t.readErr)
		} else {
			_ = outW.Close()
		}
		p.done <- nil
	}()
	return p, nil
}

func TestApplyPulledDiffEnforcesPatchSizeCapAndSupportsSHA256EmptyTree(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("init\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, repo, "add", ".")
	pullTestGit(t, repo, "commit", "-m", "init")
	base := pullTestGit(t, repo, "rev-parse", "HEAD")

	pullTestGit(t, repo, "checkout", "-b", "big")
	if err := os.WriteFile(filepath.Join(repo, "big.txt"), []byte(strings.Repeat("0123456789abcdef\n", 1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, repo, "add", ".")
	pullTestGit(t, repo, "commit", "-m", "big")
	bigSHA := pullTestGit(t, repo, "rev-parse", "HEAD")
	pullTestGit(t, repo, "checkout", "main")

	_, err := applyPulledDiffToWorktree(context.Background(), repo, base, bigSHA, "refs/test/big", 512)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "pull_too_big" {
		t.Fatalf("oversized patch err = %v, want pull_too_big", err)
	}

	// Verify SHA-256 empty-tree hash selection when there is no merge-base.
	sha256Repo := filepath.Join(tmp, "sha256")
	if err := os.MkdirAll(sha256Repo, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), "git", "-C", sha256Repo, "init", "--object-format=sha256", "-b", "main")
	if out, initErr := cmd.CombinedOutput(); initErr != nil {
		t.Skipf("git does not support --object-format=sha256: %v (%s)", initErr, string(out))
	}
	if err := os.WriteFile(filepath.Join(sha256Repo, "hello.txt"), []byte("sha256\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, sha256Repo, "add", ".")
	pullTestGit(t, sha256Repo, "commit", "-m", "sha256")
	oid256 := pullTestGit(t, sha256Repo, "rev-parse", "HEAD")
	if len(oid256) != 64 {
		t.Fatalf("expected 64-char SHA-256 oid, got %q", oid256)
	}
	stat := computePullDiffStat(context.Background(), sha256Repo, "", oid256)
	if stat.Files != 1 || stat.Insertions != 1 {
		t.Fatalf("SHA-256 computePullDiffStat = %+v, want Files=1 Insertions=1", stat)
	}
}

func TestSanitizePullBranchSegmentStripsRepeatedLockSuffixes(t *testing.T) {
	for in, want := range map[string]string{
		"foo.lock":       "foo",
		"foo.lock.lock":  "foo",
		"foo.lock-.lock": "foo",
	} {
		if got := sanitizePullBranchSegment(in); got != want {
			t.Errorf("sanitizePullBranchSegment(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPullFlaggedHintQuotesArguments(t *testing.T) {
	rev := review.Result{
		Findings: []review.Finding{{Path: ".github/workflows/ci.yml", Detail: "workflow"}},
	}
	err := enforcePullReview(Host{Name: "my box"}, &Session{ID: "abcd2345"}, "base ref", "refs/test/my branch", rev, PullBundleOptions{})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "pull_flagged" {
		t.Fatalf("enforcePullReview = %v, want pull_flagged", err)
	}
	if !strings.Contains(ue.Hint, "git diff 'base ref' 'refs/test/my branch'") {
		t.Errorf("hint did not shell-quote diff refs: %q", ue.Hint)
	}
	if !strings.Contains(ue.Hint, "'my box/abcd2345'") {
		t.Errorf("hint did not shell-quote host/session target: %q", ue.Hint)
	}
}

func TestApplyPulledBranchPassesExpectedOldValueToUpdateRef(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell git wrapper test requires Unix")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, repo, "add", ".")
	pullTestGit(t, repo, "commit", "-m", "c1")
	c1 := pullTestGit(t, repo, "rev-parse", "HEAD")

	pullTestGit(t, repo, "checkout", "-b", "src")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pullTestGit(t, repo, "add", ".")
	pullTestGit(t, repo, "commit", "-m", "c2")
	c2 := pullTestGit(t, repo, "rev-parse", "HEAD")
	pullTestGit(t, repo, "checkout", "main")

	// Wrap git to record update-ref invocations.
	logFile := filepath.Join(tmp, "git-update-ref.log")
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(binDir, "git")
	script := "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"update-ref\" ]; then\n    printf '%s\\n' \"$*\" >> " + ShellQuote(logFile) + "\n    break\n  fi\ndone\nexec " + ShellQuote(realGit) + " \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// 1. Creating new branch passes all-zero expected oldvalue.
	if _, _, err := applyPulledBranch(context.Background(), PullBundleOptions{LocalRepo: repo}, Host{Name: "box"}, "abcd2345", "feat", "newbr", c1, nil); err != nil {
		t.Fatalf("applyPulledBranch create: %v", err)
	}
	// 2. Updating existing branch passes observed c1 as expected oldvalue.
	if _, _, err := applyPulledBranch(context.Background(), PullBundleOptions{LocalRepo: repo}, Host{Name: "box"}, "abcd2345", "feat", "newbr", c2, nil); err != nil {
		t.Fatalf("applyPulledBranch update: %v", err)
	}
	logged, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read update-ref log: %v", err)
	}
	zeroOID := strings.Repeat("0", len(c1))
	if !strings.Contains(string(logged), "update-ref refs/heads/newbr "+c1+" "+zeroOID) {
		t.Errorf("create update-ref missing all-zero CAS oldvalue:\n%s", string(logged))
	}
	if !strings.Contains(string(logged), "update-ref refs/heads/newbr "+c2+" "+c1) {
		t.Errorf("update update-ref missing observed oldSHA CAS oldvalue:\n%s", string(logged))
	}
}
