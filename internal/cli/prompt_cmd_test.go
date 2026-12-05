package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/hostbinaries"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/onboard"
)

// The questions of the prompt table, run as commands with --no-input
// (docs/contributing/cli-spec.md 6.4).

// mainRun runs Main with args, and returns its stdout, its stderr and its
// exit code.
func mainRun(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	old := os.Args
	defer func() { os.Args = old }()
	os.Args = append([]string{"client"}, args...)
	var code int
	out, errOut := captureOutput(t, func() { code = Main() })
	return out, errOut, code
}

// promptingSSH is an ssh that would ask for a password without
// BatchMode=yes, and writes a line of its own to stderr. It answers the
// probe as a Linux host without the helper, and reaches nothing else.
const promptingSSH = `echo "$@" >> "$HOME/ssh.log"
echo "ssh-noise: a banner from ssh" >&2
case " $* " in *" BatchMode=yes "*) ;; *) echo "Password: " >&2; sleep 5;; esac
for a; do last=$a; done
case "$last" in probe.invalid) exit 255;; esac
case " $* " in *" -G "*) exit 0;; esac
case "$last" in
*"ssh_host_"*) echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@example.invalid"; exit 0;;
*"uname -sm"*) echo "Linux aarch64"; exit 0;;
esac
exit 255
`

// The second acceptance line of C4: with --no-input, `host add box` fails
// with exit code 4 and the flag --yes. Input off also means that SSH asks
// nothing (BatchMode=yes), and that its own words stay off stderr.
func TestHostAddNoInputCommand(t *testing.T) {
	if _, ok := hostbinaries.NewEmbeddedStore().For("linux", "arm64"); !ok {
		t.Skip("this build has no helper for linux/arm64 (run just helpers)")
	}
	h := hosttest.New(t)
	h.Script("ssh", promptingSSH)
	t.Setenv("PATH", filepath.Join(h.Root, "bin")+":"+os.Getenv("PATH"))
	out, errOut, code := mainRun(t, "host", "add", "plain", "--no-input")
	if code != 4 || out != "" || !strings.Contains(errOut, "Error: host add needs a yes to install the helper on plain, and input is off.") ||
		!strings.Contains(errOut, "Try: "+brand.Name+" host add plain --no-input --yes") {
		t.Fatalf("host add --no-input: exit %d\nstdout %q\nstderr %s", code, out, errOut)
	}
	if strings.Contains(errOut, "ssh-noise") || strings.Contains(errOut, "Password") {
		t.Errorf("ssh asked, or its words reached stderr:\n%s", errOut)
	}
	if _, err := client.FindHost("plain"); err == nil {
		t.Error("the host was saved")
	}
	// Every ssh ran with BatchMode=yes, so none could ask: a test of the
	// time it took would fail on a busy machine.
	log, _ := os.ReadFile(filepath.Join(h.Home, "ssh.log"))
	if len(log) == 0 || strings.Contains(string(log), "base64") {
		t.Errorf("ssh ran %q", log)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(log)), "\n") {
		if !strings.Contains(" "+l+" ", " BatchMode=yes ") {
			t.Errorf("ssh ran without BatchMode=yes: %q", l)
		}
	}

	// With --json too, stderr gets only JSON lines.
	if err := client.SaveHosts(context.Background(), []client.Host{{Name: "plain", SSH: "plain"}}); err != nil {
		t.Fatal(err)
	}
	out, errOut, code = mainRun(t, "host", "test", "plain", "--json")
	if code != 1 || out != "" || strings.Count(errOut, "\n") != 1 || !json.Valid([]byte(errOut)) || strings.Contains(errOut, "Password") {
		t.Errorf("host test --json: exit %d\nstdout %q\nstderr %q", code, out, errOut)
	}
}

// host destroy needs -y with input off.
func TestHostDestroyNoInputCommand(t *testing.T) {
	withFake(t, nil)
	if err := saveHost(context.Background(), client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}); err != nil {
		t.Fatal(err)
	}
	got, code := lineErr(t, "host", "destroy", "box", "--no-input")
	if code != 4 || !strings.Contains(got, "Try: "+brand.Name+" host destroy box --no-input -y") {
		t.Errorf("host destroy --no-input: exit %d\n%s", code, got)
	}
	if _, err := client.FindHost("box"); err != nil {
		t.Error("the host was forgotten")
	}
}

// With input off, host add takes the checklist's default: it offers no
// agent, and says how to install each. A cancel at the checklist says what
// host add changed before it.
func TestHostAddChecklistRow(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.SetAgents([]api.AgentCheck{{Kind: "claude", Title: "Claude Code", Support: "first-class"}})
	box := client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}
	errOut, err := said(t, func() error { return addHost(context.Background(), quietPrompts(), box, false) })
	if err != nil || strings.Contains(errOut, "Type the numbers") || !strings.Contains(errOut, "box is ready.") {
		t.Fatalf("input off: %v\n%s", err, errOut)
	}

	var out bytes.Buffer
	_, err = said(t, func() error { return addHost(context.Background(), testPrompts("", &out), box, false) })
	if !isCancel(err) || err.Error() != "Cancelled. Done before that: saved the host box." {
		t.Fatalf("a cancel at the checklist: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "Type the numbers to install") {
		t.Errorf("the checklist did not ask:\n%s", out.String())
	}
}

// host add records each change as it makes it: a cancel after the
// helper's install, before the checklist, says that the helper was
// installed.
func TestHostAddCancelAfterTheInstall(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.NoHelper = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tr.OnRun = func(remote string) {
		if strings.HasSuffix(remote, " prune") { // the install's last step
			cancel()
		}
	}
	box := client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}
	errOut, err := said(t, func() error { return addHost(ctx, quietPrompts(), box, true) })
	if !isCancel(err) || err.Error() != "Cancelled. Done before that: installed the helper on box." {
		t.Fatalf("a cancel after the install: %v\n%s", err, errOut)
	}
	if !strings.Contains(errOut, "installed") {
		t.Errorf("the install did not run:\n%s", errOut)
	}
	if !strings.Contains(errOut, "keep sessions running after you log out") || internalWords.MatchString(errOut) {
		t.Errorf("the helper consent did not explain its changes in plain English:\n%s", errOut)
	}
}

// The agents that host add installs go in the prompter's log as they are
// installed: a cancel at the second install lists the first, and the end
// of the context counts as a cancel.
func TestHostAddCancelAfterAnAgentInstall(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.SetAgents([]api.AgentCheck{{Kind: "claude", Title: "Claude Code", Support: "first-class"}, {Kind: "codex", Title: "Codex", Support: "first-class"}})
	var installed []agents.Agent
	defer func() { hostAddGuide = func(*guide) {} }()
	hostAddGuide = func(g *guide) {
		g.session = func(_ context.Context, _ client.Host, a onboard.Action) (string, bool, error) {
			if len(installed) == 1 {
				// The second install: the request meets the end of the context.
				return "", false, context.Canceled
			}
			installed = append(installed, a.Agent)
			return "ss", true, nil
		}
		g.checks = func(context.Context, client.Host) ([]api.AgentCheck, error) {
			var checks []api.AgentCheck
			for _, a := range installed {
				checks = append(checks, readyCheck(a.Kind, a.Title, api.LoginYes))
			}
			return checks, nil
		}
	}
	box := client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}
	var out bytes.Buffer
	_, err := said(t, func() error { return addHost(context.Background(), testPrompts("1 2\n", &out), box, false) })
	if len(installed) != 1 {
		t.Fatalf("installed %v\n%s", installed, out.String())
	}
	want := "Cancelled. Done before that: saved the host box, and installed " + installed[0].Title + " on box."
	if !isCancel(err) || err.Error() != want {
		t.Errorf("a cancel at the second install: %v, want %q\n%s", err, want, out.String())
	}
}

// setup with input off: a true message, and a Try: line from the command
// line with the flags that answer.
func TestSetupNoInputCommand(t *testing.T) {
	hosttest.New(t)
	got, code := lineErr(t, "setup", "--no-input")
	if code != 4 || !strings.Contains(got, "Error: setup needs --host or --create, with --yes, to answer its questions, and input is off.") ||
		!strings.Contains(got, "Try: "+brand.Name+" setup --no-input --host <host> --yes") {
		t.Errorf("setup --no-input: exit %d\n%s", code, got)
	}
	got, code = lineErr(t, "setup", "--host", "box", "--no-input")
	if code != 4 || !strings.Contains(got, "Try: "+brand.Name+" setup --host box --no-input --yes") {
		t.Errorf("setup --host box --no-input: exit %d\n%s", code, got)
	}
}

// agents install with input off starts the installer without the
// terminal, and says how to attach to answer it.
func TestAgentsInstallNoInput(t *testing.T) {
	withFake(t, nil)
	if err := saveHost(context.Background(), client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}); err != nil {
		t.Fatal(err)
	}
	term, done := inTerminal(t, "agents", "install", "claude", "--host", "box", "--no-input")
	if err := wait(t, done); err != nil {
		t.Fatalf("agents install --no-input: %v\n%s", err, term.Output())
	}
	term.WaitFor("Attach to answer its questions: " + brand.Name + " attach box/fake2")
}

// A Try: line puts the flag that answers before "--", never after it, where
// it would go to the session's command.
func TestTryLinesPutFlagsBeforeDash(t *testing.T) {
	newTestHost(t)
	got, code := lineErr(t, "new", "box", "--json", "--", "htop", "-d", "5")
	if code != 2 || !strings.Contains(got, "Try: "+brand.Name+" new box --json --detach -- htop -d 5\n") {
		t.Errorf("new --json -- htop: exit %d\n%s", code, got)
	}
	got, code = lineErr(t, "new", "box", "--dir", "~/not-there", "--no-input", "--detach", "--wall", "none", "--downgrade", "--", "sleep", "60")
	if code != 4 || !strings.Contains(got, "Try: "+brand.Name+" new box --dir '~/not-there' --no-input --detach --wall none --downgrade --mkdir -- sleep 60\n") {
		t.Errorf("new with a missing folder and a command: exit %d\n%s", code, got)
	}
	// A "--" that is a flag's value is not the end of the flags.
	got, _ = lineErr(t, "new", "box", "--name", "--", "--json")
	if !strings.Contains(got, "Try: "+brand.Name+" new box --name -- --json --detach\n") {
		t.Errorf("new --name -- --json:\n%s", got)
	}
}

// Each command that asks, run with --no-input: it fails with exit code 4
// and names the flag, or takes the default and says so on stderr.
func TestCommandsWithNoInput(t *testing.T) {
	newTestHost(t)

	// new: a missing folder needs --mkdir.
	got, code := lineErr(t, "new", "box", "--dir", "~/not-there", "--no-input", "--detach", "--wall", "none", "--downgrade")
	if code != 4 || !strings.Contains(got, "Try: "+brand.Name+" new box --dir '~/not-there' --no-input --detach --wall none --downgrade --mkdir") {
		t.Errorf("new with a missing folder: exit %d\n%s", code, got)
	}

	// doctor --fix: each fix needs -y.
	_ = os.MkdirAll(filepath.Join(client.ConfigDir(), "ssh"), 0o700)
	_ = os.WriteFile(filepath.Join(client.ConfigDir(), "ssh", "config-gone"), []byte("# generated\n"), 0o600)
	got, code = lineErr(t, "doctor", "--fix", "--no-input")
	if code != 4 || !strings.Contains(got, "doctor needs a yes for each fix, and input is off") || !strings.Contains(got, "Try: "+brand.Name+" doctor --fix --no-input -y") {
		t.Errorf("doctor --fix: exit %d\n%s", code, got)
	}
	if _, err := os.Stat(filepath.Join(client.ConfigDir(), "ssh", "config-gone")); err != nil {
		t.Error("doctor --fix with input off removed the file")
	}

	// host doctor --fix: each fix needs -y.
	old := time.Now().Add(-2 * time.Hour)
	for _, v := range []string{"v0.1.0", "v0.2.0", "v0.3.0", "v0.4.0"} {
		dir := filepath.Join(os.Getenv("XDG_DATA_HOME"), brand.Name, "bin", v)
		_ = os.MkdirAll(dir, 0o700)
		_ = os.Chtimes(dir, old, old)
	}
	got, code = lineErr(t, "host", "doctor", "box", "--fix", "--no-input")
	if code != 4 || !strings.Contains(got, "host doctor needs a yes for each fix, and input is off") || !strings.Contains(got, "Try: "+brand.Name+" host doctor box --fix --no-input -y") {
		t.Errorf("host doctor --fix: exit %d\n%s", code, got)
	}

	// setup: its flags must answer every question.
	if _, code = lineErr(t, "setup", "--no-input"); code != 4 {
		t.Errorf("setup --no-input exits with %d", code)
	}

	// The variable does the same as the flag.
	t.Setenv(noInputEnv, "1")
	if _, code = lineErr(t, "doctor", "--fix"); code != 4 {
		t.Errorf("doctor --fix with %s=1 exits with %d", noInputEnv, code)
	}
}

// host destroy needs -y with input off, and leaves the host untouched on
// no or when input is off.
func TestHostQuestionsWithInputOff(t *testing.T) {
	withFake(t, nil)
	if err := saveHost(context.Background(), client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}); err != nil {
		t.Fatal(err)
	}
	p := quietPrompts()
	p.line, p.flagsAt = []string{"host", "destroy", "box"}, 3
	err := destroyHost(context.Background(), p, "box", false, false)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Kind != client.KindNeedsAnswer || ue.Hint != brand.Name+" host destroy box -y" {
		t.Fatalf("destroy with input off: %+v", err)
	}
	if _, err := client.FindHost("box"); err != nil {
		t.Fatal("the host was forgotten")
	}
	// Enter or wrong text is a cancel, and nothing changes.
	var out bytes.Buffer
	if err := destroyHost(context.Background(), testPrompts("\n", &out), "box", false, false); !isCancel(err) {
		t.Fatalf("destroy, Enter: %v", err)
	}
	if !strings.Contains(out.String(), "Type box to delete the machine, or press Enter to keep it: ") {
		t.Fatalf("destroy asked %q", out.String())
	}
}

// addHost asks before it installs the helper: with input off it fails with
// exit code 4 and names --yes, and a no is a cancel. The command itself
// runs in TestHostAddNoInputCommand.
func TestHostAddAsksBeforeTheHelper(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.NoHelper = true
	if _, ok := hostbinaries.NewEmbeddedStore().For("linux", "arm64"); !ok {
		t.Skip("this build has no helper for linux/arm64 (run just helpers)")
	}
	box := client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}
	p := quietPrompts()
	p.line, p.flagsAt = []string{"host", "add", "box", "--no-input"}, 4
	err := addHost(context.Background(), p, box, false)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Kind != client.KindNeedsAnswer || exitCode(ue.Kind) != 4 ||
		ue.Hint != brand.Name+" host add box --no-input --yes" || ue.Msg != "host add needs a yes to install the helper on box, and input is off" {
		t.Fatalf("host add with input off: %+v", err)
	}
	if _, err := client.FindHost("box"); err == nil {
		t.Fatal("the host was saved")
	}
	for _, r := range tr.Remotes() {
		if strings.Contains(r, "base64") || strings.Contains(r, " bridge") {
			t.Fatalf("it went on after the question: %s", r)
		}
	}
	// A no at a terminal is a cancel, and nothing is installed.
	var out bytes.Buffer
	if err := addHost(context.Background(), testPrompts("n\n", &out), box, false); !isCancel(err) || !strings.Contains(out.String(), "Install it? [y/N] ") {
		t.Fatalf("a no: %v\n%s", err, out.String())
	}
}

// With input off, new skips a repository's setup script that nobody
// allowed, and says so on stderr, with the flag that runs it: one line, or
// one JSON line with --json.
func TestNewSkipsTheSetupScriptWithInputOff(t *testing.T) {
	newTestHost(t)
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	for k, v := range map[string]string{"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_CONFIG_GLOBAL": os.DevNull} {
		t.Setenv(k, v)
	}
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	repo := filepath.Join(dir, "app")
	hook := filepath.Join(repo, "."+brand.Name, "setup")
	_ = os.MkdirAll(filepath.Dir(hook), 0o755)
	if err := os.WriteFile(hook, []byte("#!/bin/sh\ntouch \"$HOME/setup-ran\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "-A"}, {"commit", "-q", "-m", "init"}} {
		c := exec.Command("git", args...)
		c.Dir = repo
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	_, errOut, err := runApart(t, "new", "box", "--dir", repo, "--detach", "--wall", "none", "--downgrade", "--no-input", "--", "sleep", "60")
	if err != nil || !strings.Contains(errOut, "Skipping the setup script of "+repo+": you have not said that it may run on box. Pass --setup-script to run it.") {
		t.Fatalf("new --no-input: %v\n%s", err, errOut)
	}
	out, errOut, err := runApart(t, "new", "box", "--dir", repo, "--detach", "--wall", "none", "--downgrade", "--json", "--", "sleep", "60")
	var warn struct {
		V       int
		Warning map[string]string
	}
	if err != nil || json.Unmarshal([]byte(errOut), &warn) != nil || warn.Warning["code"] != "setup_skipped" || !json.Valid([]byte(out)) {
		t.Fatalf("new --json: %v\nstdout %s\nstderr %s", err, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("HOME"), "setup-ran")); err == nil {
		t.Error("the setup script ran")
	}
}
