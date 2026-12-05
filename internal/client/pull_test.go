package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
)

// The answer of the helper's repo.info becomes what pull needs, and each
// error becomes one with a hint that names the host.
func TestParseRepoInfo(t *testing.T) {
	h := Host{Name: "box"}
	r, err := parseRepoInfo(h, "~/src/app", []byte(`{"repo":{"root":"/home/dev/src/app","main":"/home/dev/src/app","branch":"auth-fix","dirty":3}}`+"\n"))
	if err != nil || r != (RepoInfo{Root: "/home/dev/src/app", Main: "/home/dev/src/app", Branch: "auth-fix", Dirty: 3}) {
		t.Fatalf("%+v %v", r, err)
	}
	for _, c := range []struct{ out, msg, hint string }{
		{`{"error":{"code":"not_a_repo","message":"~ is not inside a git repository"}}`, "~/src/app on box is not in a git repository", "Start the session in a repository"},
		{`{"error":{"code":"no_git","message":"git is not installed on this host"}}`, "git is not installed on box", "Install git on box"},
		{`{"error":{"code":"git_scope","message":"could not start git in a scope on this host: Failed to connect to bus"}}`, "on box: Failed to connect to bus", brand.Name + " host doctor box"},
		{`{"error":{"code":"git","message":"git status: fatal: bad index"}}`, "bad index", "git status on box"},
		{"fatal: not a git repository\n", "could not read what box said", "host add box"},
		{`{}`, "could not read what box said", "host add box"},
	} {
		_, err := parseRepoInfo(h, "~/src/app", []byte(c.out))
		var ue *UserError
		if !errors.As(err, &ue) || !strings.Contains(ue.Msg, c.msg) || !strings.Contains(ue.Hint, c.hint) {
			t.Errorf("%s: %v, want %q with a hint %q", c.out, err, c.msg, c.hint)
		}
	}
}

// The helper's git errors say "on this host". The client names the host,
// and a git_scope error's hint runs the doctor there. Other errors pass.
func TestHostError(t *testing.T) {
	for _, c := range []struct {
		in        proto.Error
		msg, hint string
	}{
		{proto.Error{Code: api.CodeGitScope, Message: "could not start git in a scope on this host: Failed to connect to bus", Hint: "Run the doctor."},
			"could not start git in a scope on box: Failed to connect to bus", brand.Name + " host doctor box"},
		{proto.Error{Code: api.CodeGitTimeout, Message: "git ran longer than 1m0s in repo.info on this host, so the helper stopped it", Hint: "A filter may hang."},
			"git ran longer than 1m0s in repo.info on box, so the helper stopped it", "A filter may hang."},
		{proto.Error{Code: api.CodeGitHooks, Message: "git's config in /r on this host defines a hook named \"a=b\", which the helper cannot turn off", Hint: "Remove it."},
			"git's config in /r on box defines a hook named \"a=b\", which the helper cannot turn off", "Remove it."},
		{proto.Error{Code: "not_found", Message: "no session on this host", Hint: "List them."}, "no session on this host", "List them."},
	} {
		ue := hostErrorOn("box", &c.in)
		if ue.Msg != c.msg || ue.Hint != c.hint || ue.Code != c.in.Code {
			t.Errorf("hostError(%+v) = %+v, want %q, %q", c.in, ue, c.msg, c.hint)
		}
	}
}

func TestShellQuotePullArgs(t *testing.T) {
	for in, want := range map[string]string{
		"plain":             "plain",
		"a b":               "'a b'",
		"a\tb":              "'a\tb'",
		"a\nb":              "'a\nb'",
		"it's":              `'it'\''s'`,
		"ControlPath=/x/%C": "'ControlPath=/x/%C'",
	} {
		if got := ShellQuote(in); got != want {
			t.Errorf("ShellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRunLegacySSHFetchConcurrentOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake git")
	}

	writeFakeGit := func(t *testing.T, script string) string {
		t.Helper()
		binDir := t.TempDir()
		gitPath := filepath.Join(binDir, "git")
		if err := os.WriteFile(gitPath, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatalf("write fake git: %v", err)
		}
		return binDir
	}

	t.Run("concurrent_stdout_and_stderr_prefers_stderr_without_race", func(t *testing.T) {
		binDir := writeFakeGit(t, `
(
  i=0
  while [ "$i" -lt 200 ]; do
    printf 'stdout-line-%d\n' "$i"
    i=$((i + 1))
  done
) &
(
  i=0
  while [ "$i" -lt 200 ]; do
    printf 'stderr-boom-%d\n' "$i" >&2
    i=$((i + 1))
  done
) &
wait
exit 1
`)
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		err := runLegacySSHFetch(context.Background(), t.TempDir(), "ssh -o BatchMode=yes", "dev@box:/repo", "+refs/heads/main:refs/test/q", "box", "dev@box", DefaultPullMaxBytes)
		var ue *UserError
		if !errors.As(err, &ue) {
			t.Fatalf("err = %v, want *UserError", err)
		}
		if ue.Code != "fetch_failed" {
			t.Fatalf("Code = %q, want fetch_failed", ue.Code)
		}
		if !strings.Contains(ue.Msg, "stderr-boom-0") {
			t.Fatalf("Msg = %q, want stderr output", ue.Msg)
		}
		if strings.Contains(ue.Msg, "stdout-line-") {
			t.Fatalf("Msg = %q, should not mix stdout into stderr message", ue.Msg)
		}
		if !strings.Contains(ue.Hint, "ssh dev@box") {
			t.Fatalf("Hint = %q, want ssh command hint", ue.Hint)
		}
	})

	t.Run("falls_back_to_stdout_when_stderr_empty", func(t *testing.T) {
		binDir := writeFakeGit(t, "printf 'stdout-only failure\\n'\nexit 1\n")
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		err := runLegacySSHFetch(context.Background(), t.TempDir(), "ssh", "dev@box:/repo", "+refs/heads/main:refs/test/q", "box", "dev@box", DefaultPullMaxBytes)
		var ue *UserError
		if !errors.As(err, &ue) {
			t.Fatalf("err = %v, want *UserError", err)
		}
		if !strings.Contains(ue.Msg, "stdout-only failure") {
			t.Fatalf("Msg = %q, want stdout fallback", ue.Msg)
		}
	})

	t.Run("enforces_max_bytes_on_transfer", func(t *testing.T) {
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

		pullTestGit(t, remote, "checkout", "-q", "-b", "feat")
		blob := make([]byte, 128<<10)
		if _, err := rand.Read(blob); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(remote, "big.bin"), blob, 0o600); err != nil {
			t.Fatal(err)
		}
		pullTestGit(t, remote, "add", "big.bin")
		pullTestGit(t, remote, "commit", "-q", "-m", "big commit")
		wantSHA := pullTestGit(t, remote, "rev-parse", "HEAD")

		// Local shim pretending to be ssh: ignores host arg and runs git-upload-pack directly.
		fakeSSH := "sh -c 'shift; exec sh -c \"$1\"' --"

		// Transfer above cap is refused with pull_too_big and leaves ref untouched.
		err := runLegacySSHFetch(context.Background(), local, fakeSSH, "fakehost:"+remote, "+refs/heads/feat:refs/test/q", "box", "fakehost", 16<<10)
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "pull_too_big" || ue.Kind != KindRefused {
			t.Fatalf("over-budget legacy fetch = %v, want pull_too_big/KindRefused", err)
		}
		if _, rerr := localGitOut(context.Background(), local, "rev-parse", "--verify", "refs/test/q"); rerr == nil {
			t.Fatal("over-budget legacy fetch created refs/test/q")
		}

		// Transfer within cap succeeds and populates refs/test/q.
		if err := runLegacySSHFetch(context.Background(), local, fakeSSH, "fakehost:"+remote, "+refs/heads/feat:refs/test/q", "box", "fakehost", 1<<20); err != nil {
			t.Fatalf("within-budget legacy fetch: %v", err)
		}
		gotSHA := pullTestGit(t, local, "rev-parse", "--verify", "refs/test/q")
		if gotSHA != wantSHA {
			t.Fatalf("refs/test/q = %s, want %s", gotSHA, wantSHA)
		}
	})
}

func TestSessionRepoPreservesTypedRefusalAndCancel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX OpenSSH")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not installed")
	}
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	cfgPath := filepath.Join(t.TempDir(), "ssh_config")
	if err := os.WriteFile(cfgPath, []byte("Host box\n  HostName 127.0.0.1\n  Port 1\n  SetEnv LEAK=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := SessionRepo(ctx, Host{Name: "box", SSH: "box", SSHConfig: cfgPath, Trusted: false}, "/repo")
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "grant_refused" || ue.Kind != KindRefused {
		t.Fatalf("SessionRepo with SetEnv = %+v, want grant_refused KindRefused", err)
	}

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_, err = SessionRepo(cctx, Host{Name: "box", SSH: "box"}, "/repo")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("SessionRepo on cancelled ctx = %v, want context.Canceled", err)
	}
}

func TestValidateGitBranchNameKinds(t *testing.T) {
	err := validateGitBranchName(context.Background(), t.TempDir(), "-bad", "protocol", "hint")
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "protocol" || ue.Kind != KindFailed {
		t.Fatalf("protocol branch error = %+v, want KindFailed", err)
	}
	err = validateGitBranchName(context.Background(), t.TempDir(), "-bad", "bad_branch", "hint")
	if !errors.As(err, &ue) || ue.Code != "bad_branch" || ue.Kind != KindUsage {
		t.Fatalf("bad_branch error = %+v, want KindUsage", err)
	}
}

type failingWriteCloser struct{ err error }

func (f failingWriteCloser) Write([]byte) (int, error) { return 0, f.err }
func (f failingWriteCloser) Close() error              { return nil }

func TestCopyDiffPatchKillsChildOnWriteFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell producer")
	}
	// Producer writes 2 MiB to stdout (far larger than pipe buffer) and blocks unless reader closes / child is killed.
	cmd := exec.CommandContext(context.Background(), "sh", "-c", "dd if=/dev/zero bs=4096 count=512 2>/dev/null")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := copyDiffPatch(context.Background(), cmd, stdout, &stderr, failingWriteCloser{err: errors.New("no space left on device")}, 10<<20, "refs/test/q")
		done <- err
	}()
	select {
	case err := <-done:
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "apply_failed" || !strings.Contains(ue.Msg, "no space left on device") {
			t.Fatalf("copyDiffPatch = %+v, want apply_failed with write error", err)
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("copyDiffPatch hung waiting for child process after write failure")
	}
}

type failOnStartTransport struct{ starts int }

func (f *failOnStartTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("unexpected Run")
}
func (f *failOnStartTransport) Start(context.Context, string) (Proc, error) {
	f.starts++
	return nil, errors.New("unexpected Start retry")
}
func (f *failOnStartTransport) ReachHint() string { return "check host" }

func TestPullLocalAndVerifyPreserveCancellation(t *testing.T) {
	dir := t.TempDir()
	// localGitRawOut wraps underlying *exec.ExitError on non-cancel failure.
	_, err := localGitRawOut(context.Background(), dir, "rev-parse", "--verify", "HEAD")
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("localGitRawOut error = %v (%T), want wrapped *exec.ExitError", err, err)
	}

	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := localGitRawOut(cctx, dir, "rev-parse", "--verify", "HEAD"); !errors.Is(err, context.Canceled) {
		t.Fatalf("localGitRawOut cancelled = %v, want context.Canceled", err)
	}
	tr := &failOnStartTransport{}
	_, _, err = verifyOrRetryBundle(cctx, tr, Host{Name: "box"}, &Session{ID: "s1"}, PullBundleOptions{LocalRepo: dir}, api.PullBundleHeader{}, filepath.Join(dir, "missing.bundle"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("verifyOrRetryBundle cancelled = %v, want context.Canceled", err)
	}
	if tr.starts != 0 {
		t.Fatalf("verifyOrRetryBundle retried %d times on cancelled ctx", tr.starts)
	}
	if _, err := applyPulledDiffToWorktree(cctx, dir, "", "deadbeef", "refs/test/q", 1024); !errors.Is(err, context.Canceled) {
		t.Fatalf("applyPulledDiffToWorktree cancelled = %v, want context.Canceled", err)
	}
	if err := runLegacySSHFetch(cctx, dir, "ssh", "box:/repo", "+refs/heads/a:refs/test/q", "box", "box", DefaultPullMaxBytes); !errors.Is(err, context.Canceled) {
		t.Fatalf("runLegacySSHFetch cancelled = %v, want context.Canceled", err)
	}
	dctx, dcancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer dcancel()
	if err := runLegacySSHFetch(dctx, dir, "ssh", "box:/repo", "+refs/heads/a:refs/test/q", "box", "box", DefaultPullMaxBytes); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("runLegacySSHFetch expired = %v, want context.DeadlineExceeded", err)
	}
}

func TestBuildApplyConflictErrorQuotesQRef(t *testing.T) {
	qRef := "refs/" + brand.Name + "/sessions/box/s1/feat(a)#1-abcd"
	err := buildApplyConflictError(context.Background(), t.TempDir(), qRef, "error: corrupt patch", errors.New("exit 1"))
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "apply_conflict" {
		t.Fatalf("buildApplyConflictError = %+v", err)
	}
	if !strings.Contains(ue.Hint, "git diff "+ShellQuote(qRef)) {
		t.Fatalf("Hint = %q, want ShellQuote(%q)", ue.Hint, qRef)
	}

	// Paths containing invisible/control runes (such as U+200B) must stay
	// distinct during dirty-file matching, preserve raw values in JSON Data,
	// display escaped text in Msg, and avoid targeting another file in git add hints.
	const zwName = "foo\u200b.txt"
	if _, err := exec.LookPath("git"); err == nil {
		repo := t.TempDir()
		pullTestGit(t, repo, "init", "-q", "-b", "main")
		if err := os.WriteFile(filepath.Join(repo, "foo.txt"), []byte("a\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, zwName), []byte("b\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		pullTestGit(t, repo, "add", ".")
		pullTestGit(t, repo, "commit", "-q", "-m", "base")
		base := pullTestGit(t, repo, "rev-parse", "HEAD")

		pullTestGit(t, repo, "checkout", "-q", "-b", "pulled")
		if err := os.WriteFile(filepath.Join(repo, zwName), []byte("b-pulled\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		pullTestGit(t, repo, "add", zwName)
		pullTestGit(t, repo, "commit", "-q", "-m", "touch zw")
		pulled := pullTestGit(t, repo, "rev-parse", "HEAD")
		pullTestGit(t, repo, "checkout", "-q", "main")

		// Modify only foo.txt (not touched by pulled commit): must not collide with foo\u200b.txt.
		if err := os.WriteFile(filepath.Join(repo, "foo.txt"), []byte("a-local\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if dirty := checkApplyUnstagedTouchedFiles(context.Background(), repo, base, pulled); len(dirty) != 0 {
			t.Fatalf("checkApplyUnstagedTouchedFiles conflated foo.txt and foo\\u200b.txt: %q", dirty)
		}
		// Now modify foo\u200b.txt too: raw path must be returned intact.
		if err := os.WriteFile(filepath.Join(repo, zwName), []byte("b-local\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dirty := checkApplyUnstagedTouchedFiles(context.Background(), repo, base, pulled)
		if len(dirty) != 1 || dirty[0] != zwName {
			t.Fatalf("checkApplyUnstagedTouchedFiles = %q, want [%q]", dirty, zwName)
		}
	}

	dirtyErr := buildApplyDirtyError([]string{zwName})
	if !errors.As(dirtyErr, &ue) || ue.Code != "apply_dirty" {
		t.Fatalf("buildApplyDirtyError = %v", dirtyErr)
	}
	var dirtyData struct {
		Files []string `json:"files"`
	}
	if err := json.Unmarshal(ue.Data, &dirtyData); err != nil || len(dirtyData.Files) != 1 || dirtyData.Files[0] != zwName {
		t.Fatalf("apply_dirty Data = %s (err=%v), want raw %q", string(ue.Data), err, zwName)
	}
	if !strings.Contains(ue.Msg, `\u200b`) {
		t.Fatalf("apply_dirty Msg = %q, want escaped display path", ue.Msg)
	}
	if strings.Contains(ue.Hint, "git add") {
		t.Fatalf("apply_dirty Hint = %q, want generic staging instruction without git add foo.txt", ue.Hint)
	}

	confErr := buildApplyConflictError(context.Background(), t.TempDir(), qRef, "U foo.txt\nU "+zwName+"\n", errors.New("exit 1"))
	if !errors.As(confErr, &ue) || ue.Code != "apply_conflict" {
		t.Fatalf("buildApplyConflictError = %v", confErr)
	}
	var confData struct {
		Conflicts []string `json:"conflicts"`
	}
	if err := json.Unmarshal(ue.Data, &confData); err != nil || len(confData.Conflicts) != 2 || confData.Conflicts[0] != "foo.txt" || confData.Conflicts[1] != zwName {
		t.Fatalf("apply_conflict Data = %s (err=%v), want both raw paths", string(ue.Data), err)
	}
	if !strings.Contains(ue.Msg, `\u200b`) {
		t.Fatalf("apply_conflict Msg = %q, want escaped display path", ue.Msg)
	}
}

func TestFetchImageSaveSecretsFailsClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell secret command")
	}
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	trustedHost := Host{Name: "box", Trusted: true}

	t.Run("missing_secret_refused", func(t *testing.T) {
		_, err := FetchImageSaveSecrets(ctx, Settings{}, trustedHost, &Session{Secrets: []string{"MISSING_KEY"}}, false)
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "image_secret_missing" || ue.Kind != KindRefused {
			t.Fatalf("missing secret = %+v, want image_secret_missing KindRefused", err)
		}
	})

	t.Run("failing_command_refused", func(t *testing.T) {
		settings := Settings{
			Secrets: map[string]any{"BROKEN_KEY": "exit 1"},
		}
		_, err := FetchImageSaveSecrets(ctx, settings, trustedHost, &Session{BoundSecrets: []string{"BROKEN_KEY"}}, false)
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "secret_command" {
			t.Fatalf("failing secret = %+v, want secret_command", err)
		}
	})

	t.Run("invalid_name_refused", func(t *testing.T) {
		_, err := FetchImageSaveSecrets(ctx, Settings{}, trustedHost, &Session{ExposedSecrets: []string{"bad-name!"}}, false)
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "image_secret_invalid" || ue.Kind != KindRefused {
			t.Fatalf("invalid secret = %+v, want image_secret_invalid KindRefused", err)
		}
	})

	t.Run("untrusted_host_refused_before_running_command", func(t *testing.T) {
		ranFile := filepath.Join(t.TempDir(), "ran")
		settings := Settings{
			Secrets: map[string]any{"API_TOKEN": "touch " + ShellQuote(ranFile) + " && printf tok"},
		}
		_, err := FetchImageSaveSecrets(ctx, settings, Host{Name: "box"}, &Session{Secrets: []string{"API_TOKEN"}}, false)
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "grant_refused" || ue.Kind != KindRefused {
			t.Fatalf("untrusted host = %+v, want grant_refused KindRefused", err)
		}
		if _, statErr := os.Stat(ranFile); !os.IsNotExist(statErr) {
			t.Fatalf("secret command ran on untrusted host (stat err=%v)", statErr)
		}
	})

	t.Run("on_hosts_mismatch_refused_before_running_command", func(t *testing.T) {
		ranFile := filepath.Join(t.TempDir(), "ran")
		settings := Settings{
			Secrets: map[string]any{
				"PROD_TOKEN": map[string]any{
					"run":      "touch " + ShellQuote(ranFile) + " && printf tok",
					"on_hosts": []any{"prod"},
				},
			},
		}
		_, err := FetchImageSaveSecrets(ctx, settings, trustedHost, &Session{BoundSecrets: []string{"PROD_TOKEN"}}, false)
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "secret_not_here" || ue.Kind != KindRefused {
			t.Fatalf("on_hosts mismatch = %+v, want secret_not_here KindRefused", err)
		}
		if _, statErr := os.Stat(ranFile); !os.IsNotExist(statErr) {
			t.Fatalf("secret command ran despite on_hosts refusal (stat err=%v)", statErr)
		}
	})

	t.Run("untrusted_host_allowed_when_listed_in_on_hosts", func(t *testing.T) {
		settings := Settings{
			Secrets: map[string]any{
				"SCOPED_TOKEN": map[string]any{
					"run":      "printf '%s' 'scoped-123'",
					"on_hosts": []any{"box"},
				},
			},
		}
		got, err := FetchImageSaveSecrets(ctx, settings, Host{Name: "box"}, &Session{ExposedSecrets: []string{"SCOPED_TOKEN"}}, false)
		if err != nil {
			t.Fatalf("FetchImageSaveSecrets(on_hosts match): %v", err)
		}
		if len(got) != 1 || got["SCOPED_TOKEN"] != "scoped-123" {
			t.Fatalf("got = %+v, want SCOPED_TOKEN=scoped-123", got)
		}
	})

	t.Run("skips_ssh_key_and_fetches_env_secrets", func(t *testing.T) {
		settings := Settings{
			Secrets: map[string]any{
				"DEPLOY_KEY": map[string]any{"kind": SecretKindSSHKey, "run": "exit 1"},
				"API_TOKEN":  "printf '%s' 'tok-123'",
			},
		}
		got, err := FetchImageSaveSecrets(ctx, settings, trustedHost, &Session{
			Secrets:      []string{"DEPLOY_KEY"},
			BoundSecrets: []string{"API_TOKEN"},
		}, false)
		if err != nil {
			t.Fatalf("FetchImageSaveSecrets: %v", err)
		}
		if len(got) != 1 || got["API_TOKEN"] != "tok-123" {
			t.Fatalf("got = %+v, want only API_TOKEN=tok-123", got)
		}
	})
}
