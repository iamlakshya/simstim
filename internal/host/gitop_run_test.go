package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/testhome"
)

type failingJSONWriter struct{}

func (failingJSONWriter) Write([]byte) (int, error) {
	return 0, errors.New("broken pipe")
}

func TestGitOpRetiresFilterDescendantsOnNormalCompletion(t *testing.T) {
	outsideSessionForTest(t)
	root := testhome.TempDir(t, "gop")
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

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
	if err := os.WriteFile(filepath.Join(repo, "data.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "data.txt")
	runGit("commit", "-m", "init")

	pidFile := filepath.Join(t.TempDir(), "filter.pid")
	filterScript := filepath.Join(t.TempDir(), "clean-filter.sh")
	body := fmt.Sprintf("#!/bin/sh\nsleep 30 </dev/null >/dev/null 2>&1 &\necho $! > %q\nexec cat\n", pidFile)
	if err := os.WriteFile(filterScript, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	runGit("config", "filter.repro.clean", filterScript)
	if err := os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.txt filter=repro\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "data.txt"), []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := gitOp(gitOpRepoInfo, gitOpRequest{RepoInfoArgs: api.RepoInfoArgs{Dir: repo, Changes: true}}); err != nil {
		t.Fatalf("gitOp repo.info: %v", err)
	}
	rawPID, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("filter pid file missing: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid pid %q: %v", string(rawPID), err)
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })

	// Give the kernel a short moment to reap the SIGKILLed process group.
	deadline := time.Now().Add(2 * time.Second)
	for syscall.Kill(pid, 0) == nil && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if syscall.Kill(pid, 0) == nil {
		t.Fatalf("filter background child %d survived normal gitOp completion", pid)
	}
}

func TestRunGitOpChildRemovesOrphanBundleOnAnswerWriteFailure(t *testing.T) {
	outsideSessionForTest(t)
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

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
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "a.txt")
	runGit("commit", "-m", "init")

	kind := findGitOp(gitOpBundleCreate)
	req := gitOpRequest{
		Bundle: &bundleCreateArgs{
			Dir:    repo,
			Branch: "main",
			Full:   true,
		},
	}
	if err := runGitOpChild(kind, req, json.NewEncoder(failingJSONWriter{})); err == nil {
		t.Fatal("expected runGitOpChild to fail on broken answer writer")
	}
	entries, _ := os.ReadDir(hostBundleDir())
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "pull-") && strings.HasSuffix(e.Name(), ".bundle") {
			t.Fatalf("orphaned bundle file left in %s: %s", hostBundleDir(), e.Name())
		}
	}
}

func TestHost2RunGitBoundsStdoutAndChildDropsLatePlanAfterTimeout(t *testing.T) {
	repo := initBundleGitRepo(t, 4096)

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
