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

func initBundleGitRepo(t *testing.T, blobBytes int) string {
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

	repo := initBundleGitRepo(t, 128<<10)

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

func TestBundleCreateWithDirtyRejectsNonUnbornHeadErrorAndInvalidBranch(t *testing.T) {
	outsideSessionForTest(t)
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	// 1. Not a git repository (exit code 128) must return an error, not treat as unborn.
	notRepo := t.TempDir()
	if _, err := bundleCreateWithDirty(context.Background(), &bundleCreateArgs{
		Dir:          notRepo,
		IncludeDirty: true,
		ProbeOnly:    true,
	}); err == nil {
		t.Fatal("bundleCreateWithDirty succeeded on non-repository, want error")
	}

	// 2. Cancelled context must return an error, not treat as unborn.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := bundleCreateWithDirty(cctx, &bundleCreateArgs{
		Dir:          notRepo,
		IncludeDirty: true,
		ProbeOnly:    true,
	}); err == nil {
		t.Fatal("bundleCreateWithDirty succeeded with cancelled context, want error")
	}

	// 3. Invalid branch name on clean repo must be rejected by check-ref-format.
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(repo, "f.txt"), []byte("hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "f.txt")
	runGit("commit", "-m", "init")

	var pe *proto.Error
	if _, err := bundleCreateWithDirty(context.Background(), &bundleCreateArgs{
		Dir:          repo,
		Branch:       "bad..branch",
		IncludeDirty: true,
		Full:         true,
	}); !errors.As(err, &pe) || pe.Code != "bad_request" {
		t.Fatalf("bundleCreateWithDirty(bad branch) = %v, want bad_request", err)
	}

	// 4. Un-disableable git hook config must surface git_hooks rather than
	// being masked as bad_request ("invalid branch name") in both clean and dirty paths.
	cfgPath := filepath.Join(repo, ".git", "config")
	cfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfgBytes = append(cfgBytes, []byte("\n[hook \"bad=name\"]\n\tcommand = /bin/true\n")...)
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dirty := range []bool{false, true} {
		_, err := bundleCreate(context.Background(), &bundleCreateArgs{
			Dir:          repo,
			Branch:       "main",
			IncludeDirty: dirty,
			Full:         true,
		})
		if !errors.As(err, &pe) || pe.Code != api.CodeGitHooks {
			t.Fatalf("bundleCreate(IncludeDirty=%v, bad hook) = %v, want %s", dirty, err, api.CodeGitHooks)
		}
	}
}

func TestBundleCreateWithDirtySurfacesCleanupErrorAlongsideWriteError(t *testing.T) {
	outsideSessionForTest(t)
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), realGit, append([]string{"-C", repo}, args...)...)
		if out, rerr := cmd.CombinedOutput(); rerr != nil {
			t.Fatalf("git %v: %v\n%s", args, rerr, out)
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(repo, "f.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "f.txt")
	runGit("commit", "-m", "init")
	if err := os.WriteFile(filepath.Join(repo, "dirty.txt"), []byte("uncommitted\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Wrap git so snapshot-ref deletion fails while snapshot creation and bundle writing run.
	binDir := t.TempDir()
	wrapper := "#!/bin/sh\nprev=\"\"\nfor arg in \"$@\"; do\n  if [ \"$prev\" = \"update-ref\" ] && [ \"$arg\" = \"-d\" ]; then\n    echo \"simulated delete refusal\" >&2\n    exit 1\n  fi\n  prev=\"$arg\"\ndone\nexec " + shellQuote(realGit) + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "git"), []byte(wrapper), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	_, berr := bundleCreateWithDirty(context.Background(), &bundleCreateArgs{
		Dir:          repo,
		IncludeDirty: true,
		Full:         true,
		MaxBytes:     1,
	})
	var pe *proto.Error
	if !errors.As(berr, &pe) {
		t.Fatalf("bundleCreateWithDirty err = %v, want *proto.Error", berr)
	}
	if pe.Code != "pull_too_big" {
		t.Fatalf("err code = %q (msg=%q), want pull_too_big", pe.Code, pe.Message)
	}
	if !strings.Contains(pe.Message, "remove temporary snapshot ref") || !strings.Contains(pe.Message, "pull-snap-") {
		t.Fatalf("err message = %q, want snapshot ref cleanup detail preserved alongside writeErr", pe.Message)
	}
}
