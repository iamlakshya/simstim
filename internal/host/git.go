package host

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/iamlakshya/simstim/internal/api"
)

// Subprocess stdout/stderr byte ceilings for buffered host git invocations.
var (
	gitMaxStdoutBytes = 16 << 20
	gitMaxStderrBytes = 256 << 10
)

// gitHookEvents are the hook events of githooks(5), as of git 2.54.0, and
// unchanged up to 2.56.1 (https://git-scm.com/docs/githooks).
var gitHookEvents = []string{
	"applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit",
	"prepare-commit-msg", "commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge",
	"pre-push", "pre-receive", "update", "proc-receive", "post-receive", "post-update",
	"reference-transaction", "push-to-checkout", "pre-auto-gc", "post-rewrite", "sendemail-validate",
	"fsmonitor-watchman", "p4-changelist", "p4-prepare-changelist", "p4-post-changelist",
	"p4-pre-submit", "post-index-change",
}

// gitSafe starts every git command of the helper (spec 19.3). It turns off
// what a repository's config, which a session can write, makes git run:
// its fsmonitor, the hook scripts of its hooks folder, and from git 2.55
// every hook of each event, including the hooks that the config defines
// (`hook.<event>.enabled`, git-hook(1)). As a second guard, git() also turns
// off each hook that the config names. Git 2.54 has no switch for an event,
// and a hook that a session adds between that read and the command would
// run, so gitVersionGate refuses it.
var gitSafe = func() []string {
	args := make([]string, 0, 4+2*len(gitHookEvents))
	args = append(args, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null")
	for _, e := range gitHookEvents {
		args = append(args, "-c", "hook."+e+".enabled=false")
	}
	return args
}()

var gitVersionRE = regexp.MustCompile(`^git version (\d+)\.(\d+)(\.\d+)?`)

// gitVersionGate refuses git 2.54.x for an operation that can fire hooks.
// Git before 2.54 has no hooks in a repository's config, and from 2.55 the
// switch of each event turns them off. Git 2.54 runs them, and has no such
// switch: only the per-name read guards it, and a session can add a hook
// after that read. Without git, it says nothing, and the operation says
// no_git. A version that it cannot read is refused too.
func gitVersionGate(ctx context.Context) error {
	if !haveGit() {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := gitCommand(runCtx, append(slices.Clone(gitSafe), "version")...)
	stdout := newCappedBuffer(4096, cancel)
	cmd.Stdout = stdout
	err := cmd.Run()
	out := stdout.String()
	m := gitVersionRE.FindStringSubmatch(strings.TrimSpace(out))
	if err != nil || stdout.Overflowed() || m == nil {
		return UserError(api.CodeGitVersion, fmt.Sprintf("could not read the version of git on this host: %q", firstLine(out)),
			"Check git on the host with `git version`, and update it to 2.55 or later.")
	}
	if m[1] == "2" && m[2] == "54" {
		return UserError(api.CodeGitVersion, "git "+strings.TrimPrefix(m[0], "git version ")+" on this host runs the hooks that a repository's config defines, and has no switch that turns them all off, so the helper does not run it in a repository",
			"Update git on the host to 2.55 or later.")
	}
	return nil
}

// haveGit reports whether git is on PATH.
func haveGit() bool {
	_, err := exec.LookPath("git")
	return err == nil
}

// gitArgs is the command line of git with args, in the folder dir, with the
// hooks that the config names, hooks, turned off one by one.
func gitArgs(dir string, hooks []string, args ...string) []string {
	off := make([]string, 0, 2*len(hooks))
	for _, h := range hooks {
		off = append(off, "-c", "hook."+h+".enabled=false")
	}
	return slices.Concat(gitSafe, off, []string{"-C", dir}, args)
}

// git runs git with args in dir under context.Background; production git-op
// handlers call gitRun / gitRunWithEnv with their explicit operation context.
func git(dir string, args ...string) (string, error) {
	return gitRun(context.Background(), dir, args...)
}

// gitRun runs git with args in the folder dir under ctx, returning its output.
// Each command first reads the hooks that git's config defines, which runs
// nothing, so that it can turn each one off.
func gitRun(ctx context.Context, dir string, args ...string) (string, error) {
	return gitRunWithEnv(ctx, dir, nil, args...)
}

func gitRunWithEnv(ctx context.Context, dir string, extraEnv []string, args ...string) (string, error) {
	out, _, err := gitRunEnvCode(ctx, dir, extraEnv, args...)
	return out, err
}

func gitRunEnvCode(ctx context.Context, dir string, extraEnv []string, args ...string) (string, int, error) {
	hooks, err := configHooks(ctx, dir)
	if err != nil {
		return "", -1, err
	}
	return runGitEnv(ctx, dir, hooks, extraEnv, args...)
}

// gitStreamEnv streams stdout of git in dir directly into stdout while keeping
// gitSafe hook protections and a bounded stderr buffer.
func gitStreamEnv(ctx context.Context, dir string, extraEnv []string, stdout io.Writer, args ...string) error {
	hooks, err := configHooks(ctx, dir)
	if err != nil {
		return err
	}
	cmd := gitCommand(ctx, gitArgs(dir, hooks, args...)...)
	if len(extraEnv) > 0 {
		cmd.Env = append(cmd.Environ(), extraEnv...)
	}
	stderr := newCappedBuffer(gitMaxStderrBytes, nil)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("git %s: %s", strings.Join(args, " "), msg)
	}
	return nil
}

// gitCommand is a git command line under ctx, whose cancellation kills git.
// git, and whatever it starts, such as a filter, stay in the process group
// of the git operation's child, which stops all of them at its deadline
// (stopOwnProcesses).
func gitCommand(ctx context.Context, args ...string) *exec.Cmd {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.WaitDelay = 2 * time.Second
	return cmd
}

// runGit runs git under ctx, and returns its output, its exit code and an error
// that says what git said.
func runGit(ctx context.Context, dir string, hooks []string, args ...string) (string, int, error) {
	return runGitEnv(ctx, dir, hooks, nil, args...)
}

func runGitEnv(ctx context.Context, dir string, hooks, extraEnv []string, args ...string) (string, int, error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := gitCommand(runCtx, gitArgs(dir, hooks, args...)...)
	if len(extraEnv) > 0 {
		cmd.Env = append(cmd.Environ(), extraEnv...)
	}
	stdout := newCappedBuffer(gitMaxStdoutBytes, cancel)
	stderr := newCappedBuffer(gitMaxStderrBytes, nil)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if stdout.Overflowed() {
		return "", -1, fmt.Errorf("git %s: output exceeded %d byte limit", strings.Join(args, " "), gitMaxStdoutBytes)
	}
	s := strings.TrimSpace(stdout.String())
	if err != nil {
		code := -1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return s, code, fmt.Errorf("git %s: %s", strings.Join(args, " "), msg)
	}
	return s, 0, nil
}

// configHooks lists the names of the hooks that git's config defines for
// dir, as `hook.<name>.command` (git 2.54 and later). An older git has none
// to run. A name that a `-c` option cannot carry, or a config that git
// cannot read, is an error: git then runs nothing in dir.
func configHooks(ctx context.Context, dir string) ([]string, error) {
	out, code, err := runGit(ctx, dir, nil, "config", "-z", "--name-only", "--get-regexp", `^hook\..*\.command$`)
	if code == 1 && out == "" {
		return nil, nil // no such key
	}
	if err != nil {
		return nil, UserError(api.CodeGitHooks, "could not read the hooks that git's config defines in "+dir+" on this host: "+err.Error(),
			"Check the repository's config on the host with `git config --show-origin --list`.")
	}
	var names []string
	for _, key := range strings.Split(strings.Trim(out, "\x00"), "\x00") {
		name := strings.TrimSuffix(strings.TrimPrefix(key, "hook."), ".command")
		if name == "" || strings.ContainsRune(name, '=') || strings.ContainsFunc(name, unicode.IsControl) {
			return nil, UserError(api.CodeGitHooks, fmt.Sprintf("git's config in %s on this host defines a hook named %q, which the helper cannot turn off", dir, name),
				"Remove the hook on the host with `git config --remove-section 'hook.<name>'`, then try again.")
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names, nil
}
