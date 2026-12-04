package cli

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestNewSecretGrantGateAndInteractiveTrustPrompt(t *testing.T) {
	th := newTestHost(t)
	t.Setenv(noInputEnv, "")
	ranSentinel := filepath.Join(th.h.Home, "secret-ran")
	canary := "CANARY-H5-NEVER-ON-DISK-9a8b7c6d"
	canaryFile := filepath.Join(t.TempDir(), "canary-secret")
	if err := os.WriteFile(canaryFile, []byte(canary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeSettings(t, `
[secrets]
PLAIN_TOK = "touch '`+ranSentinel+`'; cat '`+canaryFile+`'"

[secrets.SCOPED_TOK]
run = "echo scoped-val"
on_hosts = ["box"]

[secrets.OTHER_TOK]
run = "touch '`+ranSentinel+`'; echo other-val"
on_hosts = ["other"]
`)

	// 1. Without a terminal (pipe / --no-input), untrusted host refuses with exit 5
	// and NEVER executes the secret's command.
	got, code := lineErr(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--secret", "PLAIN_TOK", "--", "sleep", "5")
	if code != 5 || !strings.Contains(got, "untrusted host box") || !strings.Contains(got, brand.Name+" host set box trusted=true") {
		t.Fatalf("untrusted secret without tty = exit %d:\n%s", code, got)
	}
	if _, err := os.Stat(ranSentinel); err == nil {
		t.Fatal("secret command ran despite untrusted refusal")
	}

	// 2. on_hosts = ["box"] allows sending SCOPED_TOK even while box is untrusted.
	outFile := filepath.Join(th.h.Home, "scoped.out")
	okSaid(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--secret", "SCOPED_TOK", "--", "/bin/sh", "-c", "printf '%s' \"$SCOPED_TOK\" > "+outFile+"; exec sleep 60")
	hosttest.WaitFor(t, 10*time.Second, "scoped secret file", func() bool {
		b, err := os.ReadFile(outFile)
		return err == nil && string(b) == "scoped-val"
	})

	// 3. on_hosts = ["other"] refuses on box even at a terminal without offering to mark box trusted.
	term, done := inTerminal(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--secret", "OTHER_TOK", "--", "sleep", "5")
	err := wait(t, done)
	if _, code := reportOf(err); code != 5 || !strings.Contains(err.Error(), "OTHER_TOK") {
		t.Fatalf("on_hosts mismatch at tty = exit %d, %v", code, err)
	}
	if strings.Contains(string(term.Output()), "Mark box trusted?") {
		t.Fatalf("on_hosts mismatch should not ask to trust box:\n%s", term.Output())
	}
	if _, err := os.Stat(ranSentinel); err == nil {
		t.Fatal("secret command ran despite on_hosts refusal")
	}

	// 4. At a terminal with --no-input, refuses with exit 5 without prompting or running command.
	term, done = inTerminal(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--secret", "PLAIN_TOK", "--no-input", "--", "sleep", "5")
	err = wait(t, done)
	if _, code := reportOf(err); code != 5 {
		t.Fatalf("untrusted secret with --no-input at tty = exit %d, %v", code, err)
	}
	if strings.Contains(string(term.Output()), "Mark box trusted?") {
		t.Fatalf("--no-input prompted:\n%s", term.Output())
	}
	if _, err := os.Stat(ranSentinel); err == nil {
		t.Fatal("secret command ran despite --no-input refusal")
	}

	// 5. At a terminal, answering Enter (default N) refuses with exit 5 and keeps box untrusted.
	term, done = inTerminal(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--secret", "PLAIN_TOK", "--", "sleep", "5")
	term.WaitFor("box is not marked trusted. It would hold PLAIN_TOK in memory, and its root could read it. Mark box trusted? [y/N]")
	term.Type("\r")
	err = wait(t, done)
	if _, code := reportOf(err); code != 5 {
		t.Fatalf("Enter at trust prompt = exit %d, %v", code, err)
	}
	if h, _ := client.FindHost("box"); h.Trusted {
		t.Fatal("Enter marked box trusted")
	}
	if _, err := os.Stat(ranSentinel); err == nil {
		t.Fatal("secret command ran after declining trust prompt")
	}

	// 6. At a terminal, answering y marks box trusted (with pinned-key check), saves hosts.toml,
	// and starts the session. Secret value never lands on disk under state or config dirs.
	term, done = inTerminal(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--name", "with-secret", "--secret", "PLAIN_TOK", "--", "sleep", "60")
	term.WaitFor("Mark box trusted? [y/N]")
	term.Type("y\r")
	if err := wait(t, done); err != nil {
		t.Fatalf("answering y at trust prompt: %v\n%s", err, term.Output())
	}
	if h, _ := client.FindHost("box"); !h.Trusted {
		t.Fatal("answering y did not persist trusted=true")
	}
	if _, err := os.Stat(ranSentinel); err != nil {
		t.Fatalf("secret command did not run after trusting box: %v", err)
	}
	for _, root := range []string{client.StateDir(), client.ConfigDir()} {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if d.IsDir() {
				return nil
			}
			b, rerr := os.ReadFile(p)
			if rerr == nil && strings.Contains(string(b), canary) {
				t.Errorf("canary secret value written to %s", p)
			}
			return nil
		})
	}
}

func TestResumeUntrustedSecretGate(t *testing.T) {
	th := newTestHost(t)
	t.Setenv(noInputEnv, "")
	ranSentinel := filepath.Join(th.h.Home, "resume-ran")
	writeSettings(t, "[secrets]\nGITHUB_TOKEN = \"touch '"+ranSentinel+"'; echo gh\"\n")

	id := newSession(t, "short", "sleep", "60")
	pid := hosttest.HolderPID(t, id)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if err := hosttest.Reap(pid, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	m.Secrets = []string{"GITHUB_TOKEN"}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	// Non-interactive resume on untrusted host refuses with exit 5 before running secret command.
	got, code := lineErr(t, "resume", "box/"+id, "--detach", "--secret", "GITHUB_TOKEN")
	if code != 5 || !strings.Contains(got, "untrusted host box") || !strings.Contains(got, "host set box trusted=true") {
		t.Fatalf("untrusted resume = exit %d:\n%s", code, got)
	}
	if _, err := os.Stat(ranSentinel); err == nil {
		t.Fatal("resume secret command ran despite untrusted refusal")
	}

	// Interactive resume offers to mark box trusted; answering y trusts box and resumes.
	term, done := inTerminal(t, "resume", "box/"+id, "--detach", "--secret", "GITHUB_TOKEN")
	term.WaitFor("box is not marked trusted. It would hold GITHUB_TOKEN in memory, and its root could read it. Mark box trusted? [y/N]")
	term.Type("y\r")
	if err := wait(t, done); err != nil {
		t.Fatalf("interactive resume after trusting: %v\n%s", err, term.Output())
	}
	if h, _ := client.FindHost("box"); !h.Trusted {
		t.Fatal("interactive resume did not persist trusted=true")
	}
	if _, err := os.Stat(ranSentinel); err != nil {
		t.Fatalf("resume secret command did not run after trusting: %v", err)
	}
}

func TestAlertsUntrustedRefusesTokensAndCredentialedURLs(t *testing.T) {
	th := newTestHost(t)
	ranSentinel := filepath.Join(th.h.Home, "alert-tok-ran")

	// --token-command on untrusted host refuses with exit 5 BEFORE running command.
	got, code := lineErr(t, "host", "alerts", "set", "box",
		"--ntfy", "https://ntfy.example.com/topic",
		"--token-command", "touch '"+ranSentinel+"'; echo tk_123")
	if code != 5 || !strings.Contains(got, "alert token") || !strings.Contains(got, "host set box trusted=true") {
		t.Fatalf("untrusted --token-command = exit %d:\n%s", code, got)
	}
	if _, err := os.Stat(ranSentinel); err == nil {
		t.Fatal("--token-command ran despite untrusted refusal")
	}

	// Credentialed webhook URLs are refused on untrusted host.
	for _, u := range []string{
		"https://hooks.slack.com/services/T1/B2/SECRET",
		"https://discord.com/api/webhooks/123/SECRET",
		"https://user:pass@hooks.example.com/hook",
		"https://hooks.example.com/hook?token=secret",
	} {
		got, code = lineErr(t, "host", "alerts", "set", "box", "--webhook", u)
		if code != 5 || !strings.Contains(got, "credentials") {
			t.Errorf("untrusted webhook %q = exit %d:\n%s", u, code, got)
		}
	}

	// Plain ntfy without token and plain command remain allowed on untrusted host.
	out := ok(t, "host", "alerts", "set", "box", "--ntfy", "https://ntfy.example.com/public-topic")
	if !strings.Contains(out, "Alerts on box are on") {
		t.Errorf("plain ntfy on untrusted = %q", out)
	}
}

func TestHostRmPrintsRotateList(t *testing.T) {
	th := newTestHost(t)
	writeSettings(t, `
[secrets]
UNRELATED = "echo u"
HOST_TOK = "echo h"
SESS_TOK = "echo s"

[secrets.SCOPED_TOK]
run = "echo sc"
on_hosts = ["box"]

[secrets.DEPLOY_KEY]
run = "echo dk"
kind = "ssh-key"
on_hosts = ["box"]
`)
	th.ch.Secrets = []string{"HOST_TOK"}
	if err := saveHost(context.Background(), th.ch); err != nil {
		t.Fatal(err)
	}
	client.RememberSession("box", client.Session{
		ID:      "abcd2345",
		Name:    "app",
		Secrets: []string{"SESS_TOK"},
	})

	// 1. Plain `host rm` prints rotate list for host's secrets, SSH keys, on_hosts and session records,
	// and omits UNRELATED.
	out := okSaid(t, "host", "rm", "box")
	want := "Rotate these secrets, which box got: DEPLOY_KEY, HOST_TOK, SCOPED_TOK, SESS_TOK."
	if !strings.Contains(out, want) {
		t.Fatalf("host rm output missing rotate line %q:\n%s", want, out)
	}
	if strings.Contains(out, "UNRELATED") {
		t.Fatalf("host rm rotate list included unrelated secret:\n%s", out)
	}

	// 2. `host rm --destroy` also prints the rotate list.
	if err := saveHost(context.Background(), th.ch); err != nil {
		t.Fatal(err)
	}
	out = okSaid(t, "host", "rm", "box", "--destroy", "--confirm", "box")
	if !strings.Contains(out, want) {
		t.Fatalf("host rm --destroy output missing rotate line %q:\n%s", want, out)
	}
}

func TestForwardCookieNoticeOnUntrustedUnwalledHost(t *testing.T) {
	th := newTestHost(t)
	id := newSession(t, "web", "sleep", "60")

	// Untrusted host prints localhost cookie notice even for unwalled forwards.
	out := okSaid(t, "forward", "box/web", "45691:3000")
	if !strings.Contains(out, "localhost shares cookies") || !strings.Contains(out, "http://"+id+".localhost:45691") {
		t.Fatalf("untrusted unwalled forward missing cookie notice:\n%s", out)
	}

	// Trusted host omits the cookie notice for unwalled forwards.
	th.ch.Trusted = true
	if err := saveHost(context.Background(), th.ch); err != nil {
		t.Fatal(err)
	}
	out = okSaid(t, "forward", "box/web", "45692:3000")
	if strings.Contains(out, "localhost shares cookies") {
		t.Fatalf("trusted unwalled forward unexpectedly printed cookie notice:\n%s", out)
	}
}

func TestEnsureSecretGrantRefusesConcurrentHostOrPinChange(t *testing.T) {
	t.Setenv(noInputEnv, "")
	root := t.TempDir()
	st := client.NewStore(client.Roots{
		ConfigDir: filepath.Join(root, "config"),
		CacheDir:  filepath.Join(root, "cache"),
		StateDir:  filepath.Join(root, "state"),
		HomeDir:   filepath.Join(root, "home"),
	})
	ctx := client.WithStore(context.Background(), st)
	settings := client.Settings{
		Secrets: map[string]any{
			"TOK": "echo secret",
		},
	}

	makeCmd := func(before func()) *cobra.Command {
		tty := true
		var out, errOut bytes.Buffer
		ios := &IOStreams{
			In: &hookReader{
				r:      strings.NewReader("y\n"),
				before: before,
			},
			Out:    &out,
			ErrOut: &errOut,
			InTTY:  &tty,
			ErrTTY: &tty,
		}
		cmd := &cobra.Command{Use: "new"}
		attachIO(cmd, ios)
		cmd.SetContext(withIO(ctx, ios))
		return cmd
	}

	// Case 1: hosts.toml SSH target changes while waiting on the trust prompt.
	h := client.Host{Name: "box", SSH: "dev@host-a"}
	if err := st.SaveHosts(ctx, []client.Host{h}); err != nil {
		t.Fatal(err)
	}
	cmd := makeCmd(func() {
		changed := h
		changed.SSH = "dev@host-b"
		if err := st.SaveHosts(ctx, []client.Host{changed}); err != nil {
			t.Errorf("mutate host: %v", err)
		}
	})
	err := ensureSecretGrant(ctx, cmd, settings, &h, []string{"TOK"}, nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "host_changed" {
		t.Fatalf("ensureSecretGrant after SSH target change = %v, want host_changed", err)
	}
	if cur, ferr := st.FindHost("box"); ferr != nil || cur.Trusted {
		t.Fatalf("host after SSH target change = %+v, err=%v; want untrusted", cur, ferr)
	}

	// Case 2: pinned SSH key file changes while waiting on the trust prompt.
	h = client.Host{Name: "box", SSH: "dev@host-a"}
	if err := st.SaveHosts(ctx, []client.Host{h}); err != nil {
		t.Fatal(err)
	}
	pinPath, err := st.PinPath("box")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(pinPath), 0o700); err != nil {
		t.Fatal(err)
	}
	sig1, _ := makeSigner(t)
	sig2, _ := makeSigner(t)
	writePin := func(line string) {
		if err := os.WriteFile(pinPath, []byte(line), 0o600); err != nil {
			t.Errorf("write pin: %v", err)
		}
	}
	writePin("box " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sig1.PublicKey()))) + "\n")
	cmd = makeCmd(func() {
		writePin("box " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sig2.PublicKey()))) + "\n")
	})
	err = ensureSecretGrant(ctx, cmd, settings, &h, []string{"TOK"}, nil)
	if !errors.As(err, &ue) || ue.Code != "host_changed" {
		t.Fatalf("ensureSecretGrant after pin change = %v, want host_changed", err)
	}
	if cur, ferr := st.FindHost("box"); ferr != nil || cur.Trusted {
		t.Fatalf("host after pin change = %+v, err=%v; want untrusted", cur, ferr)
	}
}

func TestFetchExistingSessionSecretsUsesContextStoreAndStrictSettings(t *testing.T) {
	hosttest.New(t)
	writeConfigFiles(t, "", "")

	isoRoot := t.TempDir()
	isoStore := client.NewStore(client.Roots{
		ConfigDir:  filepath.Join(isoRoot, "config"),
		CacheDir:   filepath.Join(isoRoot, "cache"),
		StateDir:   filepath.Join(isoRoot, "state"),
		HomeDir:    filepath.Join(isoRoot, "home"),
		RuntimeDir: filepath.Join(isoRoot, "run"),
	})
	if err := os.MkdirAll(isoStore.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// Context Store grants SECRET_A via on_hosts while DefaultStore has empty config.
	validCfg := "[secrets.SECRET_A]\nrun = \"printf iso-secret\"\non_hosts = [\"box\"]\n"
	if err := os.WriteFile(isoStore.SettingsPath(), []byte(validCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := client.WithStore(context.Background(), isoStore)
	h := client.Host{Name: "box", SSH: "box", Trusted: false, Secrets: []string{"SECRET_A"}}
	s := client.Session{ID: "s1", Name: "s1", Secrets: []string{"SECRET_A"}}
	cmd := &cobra.Command{Use: "resume"}
	cmd.SetContext(ctx)

	vals, err := fetchExistingSessionSecrets(ctx, cmd, &h, s, nil, nil, false)
	if err != nil {
		t.Fatalf("fetchExistingSessionSecrets with isolated store = %v, want success", err)
	}
	if string(vals["SECRET_A"]) != "iso-secret" {
		t.Fatalf("SECRET_A = %q, want %q", vals["SECRET_A"], "iso-secret")
	}

	// Broken config.toml must fail closed instead of falling back to empty defaults.
	if err := os.WriteFile(isoStore.SettingsPath(), []byte("[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := fetchExistingSessionSecrets(ctx, cmd, &h, s, nil, nil, false); err == nil {
		t.Fatal("fetchExistingSessionSecrets succeeded on broken config.toml, want error")
	}
}
