package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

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

func TestFetchArgs(t *testing.T) {
	h := Host{Name: "box", SSH: "dev@box"}
	got := FetchArgs(h, "/home/dev/src/app", "auth-fix", "review/auth-fix", false)
	want := []string{"fetch", "--no-tags", "dev@box:/home/dev/src/app", "refs/heads/auth-fix:refs/heads/review/auth-fix"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := FetchArgs(h, "/r", "b", "b", true); got[3] != "+refs/heads/b:refs/heads/b" {
		t.Errorf("force: %q", got[3])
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

		err := runLegacySSHFetch(context.Background(), t.TempDir(), "ssh -o BatchMode=yes", "dev@box:/repo", "+refs/heads/main:refs/test/q", "dev@box")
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

		err := runLegacySSHFetch(context.Background(), t.TempDir(), "ssh", "dev@box:/repo", "+refs/heads/main:refs/test/q", "dev@box")
		var ue *UserError
		if !errors.As(err, &ue) {
			t.Fatalf("err = %v, want *UserError", err)
		}
		if !strings.Contains(ue.Msg, "stdout-only failure") {
			t.Fatalf("Msg = %q, want stdout fallback", ue.Msg)
		}
	})
}
