package host

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func initHost2GitRepo(t *testing.T, blobBytes int) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q", "-b", "main")
	buf := make([]byte, blobBytes)
	_, _ = rand.Read(buf)
	if err := os.WriteFile(filepath.Join(repo, "blob.bin"), buf, 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", "blob.bin")
	run("commit", "-q", "-m", "init")
	return repo
}

func TestHost2BundleStreamsIntoStateDirAndEnforcesCapMidStream(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	stateDir := filepath.Join(home, "state")
	runDir := testhome.TempDir(t, "rt")
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	repo := initHost2GitRepo(t, 128<<10)

	// 1. Successful bundle stages under disk-backed StateDir/bundles, never RuntimeDir.
	res, err := bundleCreate(context.Background(), &bundleCreateArgs{
		Dir:      repo,
		Branch:   "main",
		Full:     true,
		MaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("bundleCreate: %v", err)
	}
	defer os.Remove(res.Path)
	if !strings.HasPrefix(res.Path, paths.StateDir()) {
		t.Fatalf("bundle path %q is not under disk-backed StateDir %q", res.Path, paths.StateDir())
	}
	if strings.HasPrefix(res.Path, paths.RuntimeDir()) {
		t.Fatalf("bundle path %q unexpectedly staged under RuntimeDir %q", res.Path, paths.RuntimeDir())
	}

	// 2. Overflow aborts streaming mid-write and removes the partial file.
	var pe *proto.Error
	_, err = bundleCreate(context.Background(), &bundleCreateArgs{
		Dir:      repo,
		Branch:   "main",
		Full:     true,
		MaxBytes: 1024,
	})
	if !errors.As(err, &pe) || pe.Code != "pull_too_big" {
		t.Fatalf("bundleCreate(tiny cap) = %v, want pull_too_big", err)
	}
	entries, _ := os.ReadDir(hostBundleDir())
	for _, e := range entries {
		if e.Name() != filepath.Base(res.Path) {
			t.Errorf("leftover partial bundle file in %s: %s", hostBundleDir(), e.Name())
		}
	}
}

func TestHost2BundleDirtyProbePropagatesGitErrors(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	notARepo := t.TempDir()
	if _, err := bundleCreate(context.Background(), &bundleCreateArgs{
		Dir:          notARepo,
		IncludeDirty: true,
		ProbeOnly:    true,
	}); err == nil {
		t.Fatal("bundleCreateWithDirty(ProbeOnly) on non-repo succeeded, want error from git status")
	}
}

func TestHost2GitOpAndPullBundleBoundStdinSizeAndTimeout(t *testing.T) {
	oldGitLim, oldGitTO := gitOpRequestLimit, gitOpRequestReadTimeout
	oldPullLim, oldPullTO := pullBundleRequestLimit, pullBundleReadTimeout
	gitOpRequestLimit = 64
	gitOpRequestReadTimeout = 50 * time.Millisecond
	pullBundleRequestLimit = 64
	pullBundleReadTimeout = 50 * time.Millisecond
	t.Cleanup(func() {
		gitOpRequestLimit, gitOpRequestReadTimeout = oldGitLim, oldGitTO
		pullBundleRequestLimit, pullBundleReadTimeout = oldPullLim, oldPullTO
	})

	// 1. Oversized RunGitOp request fails with bad_request before launching git.
	oversized := strings.NewReader(`{"dir":"` + strings.Repeat("a", 200) + `"}`)
	var out bytes.Buffer
	var pe *proto.Error
	if err := RunGitOp([]string{gitOpRepoInfo}, oversized, &out); !errors.As(err, &pe) || pe.Code != "bad_request" {
		t.Fatalf("RunGitOp(oversized) = %v, want bad_request", err)
	}

	// 2. Stalled RunGitOp stdin times out promptly.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	start := time.Now()
	if err := RunGitOp([]string{gitOpRepoInfo}, pr, &out); !errors.As(err, &pe) || pe.Code != "bad_request" {
		t.Fatalf("RunGitOp(stalled) = %v, want bad_request timeout", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("RunGitOp(stalled) took %v, want prompt timeout", time.Since(start))
	}

	// 3. Oversized RunPullBundle request returns bad_request header.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	id := "pull2345"
	m := &Manifest{Schema: 1, ID: id, Name: "p", Cwd: home}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := RunPullBundle(id, strings.NewReader(`{"repo":"`+strings.Repeat("b", 200)+`"}`), &out, nil); err != nil {
		t.Fatalf("RunPullBundle(oversized) returned err %v, want header error", err)
	}
	var hdr api.PullBundleHeader
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &hdr); err != nil {
		t.Fatalf("decode pull-bundle error header %q: %v", out.String(), err)
	}
	if hdr.Error == nil || hdr.Error.Code != "bad_request" {
		t.Fatalf("pull-bundle header = %+v, want bad_request error", hdr)
	}
}

func TestHost2RunGitBoundsStdoutAndChildDropsLatePlanAfterTimeout(t *testing.T) {
	repo := initHost2GitRepo(t, 4096)

	// 1. runGitEnv stops and fails when stdout exceeds gitMaxStdoutBytes.
	oldLimit := gitMaxStdoutBytes
	gitMaxStdoutBytes = 128
	t.Cleanup(func() { gitMaxStdoutBytes = oldLimit })

	if _, err := gitRun(context.Background(), repo, "cat-file", "-p", "HEAD:blob.bin"); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("gitRun(large stdout) = %v, want output-exceeded error", err)
	}

	// 2. Explicit ctx cancels gitRun cleanly without any global gitCtx.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := gitRun(cctx, repo, "status"); err == nil {
		t.Fatal("gitRun(cancelled ctx) succeeded, want error")
	}

	// 3. Late plan callback after timeout does not emit a second JSON object.
	var buf bytes.Buffer
	kind := &gitOpKind{
		name:     "test.lateplan",
		deadline: 30 * time.Millisecond,
		run: func(ctx context.Context, _ gitOpRequest, plan func(*GitInfo)) (gitOpAnswer, error) {
			<-ctx.Done()
			// Wait a moment so AfterFunc's timedOut() encodes the timeout answer first.
			time.Sleep(40 * time.Millisecond)
			plan(&GitInfo{RepoRoot: "/late", Worktree: "/late/wt"})
			return gitOpAnswer{}, ctx.Err()
		},
	}
	if err := runGitOpChild(kind, gitOpRequest{}, json.NewEncoder(&buf)); err != nil {
		t.Fatalf("runGitOpChild: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(buf.Bytes()))
	var replies []gitOpAnswer
	for {
		var a gitOpAnswer
		if err := dec.Decode(&a); err != nil {
			break
		}
		replies = append(replies, a)
	}
	if len(replies) != 1 || replies[0].Error == nil || replies[0].Error.Code != api.CodeGitTimeout || replies[0].Plan != nil {
		t.Fatalf("runGitOpChild replies = %+v, want single git_timeout answer with no late Plan", replies)
	}
}
