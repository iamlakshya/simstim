package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/ring"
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
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(root, "run"))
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
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(root, "run"))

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

func TestRecordPulledRoutesThroughLiveUnwalledHolder(t *testing.T) {
	outsideSessionForTest(t)
	root := testhome.TempDir(t, "rpul")
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(root, "run"))

	const id = "pullown1"
	m := &Manifest{
		Schema: 1, ID: id, Name: "unwalled-live",
		CreatedAt: time.Now().UTC(),
		Agent:     AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Status:    Status{State: StateWorking, Since: time.Now().UTC()},
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	h := &Holder{
		id:       id,
		m:        m,
		log:      slog.New(slog.DiscardHandler),
		ring:     ring.New(4096),
		clients:  map[*hclient]struct{}{},
		exitedCh: make(chan struct{}),
		readDone: make(chan struct{}),
		life:     holderLifecycle{stopCh: make(chan stopReq, 1), doneCh: make(chan struct{})},
	}
	if err := h.listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { h.closeSockets() })
	go h.acceptLoop(h.ln, false)
	go h.acceptLoop(h.hookLn, true)

	const commit = "0123456789abcdef0123456789abcdef01234567"
	if err := RecordPulled(api.PulledArgs{ID: id, Commits: []string{commit}}); err != nil {
		t.Fatalf("RecordPulled: %v", err)
	}
	// A subsequent save from the live holder must preserve the recorded pull!
	if err := h.save(nil, false); err != nil {
		t.Fatalf("holder save: %v", err)
	}
	after, err := LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Pulled) != 1 || after.Pulled[0] != commit {
		t.Fatalf("manifest Pulled after holder save = %v, want [%s]", after.Pulled, commit)
	}
}

func TestBundleCreateWithDirtyRejectsNonUnbornHeadErrorAndInvalidBranch(t *testing.T) {
	outsideSessionForTest(t)
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(root, "run"))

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

	if _, err := bundleCreateWithDirty(context.Background(), &bundleCreateArgs{
		Dir:          repo,
		Branch:       "bad..branch",
		IncludeDirty: true,
		Full:         true,
	}); err == nil {
		t.Fatal("bundleCreateWithDirty accepted invalid branch name, want bad_request")
	}
}
