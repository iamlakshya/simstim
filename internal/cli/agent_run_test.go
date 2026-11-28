package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/provider/lima"
)

func TestAgentShortcutCommandsFromTableSkipShell(t *testing.T) {
	root := Root()
	for _, a := range agents.Table {
		c := subcommand(root, a.Kind)
		if c == nil {
			t.Errorf("agent %q has no top-level command", a.Kind)
			continue
		}
		if a.Kind == "shell" {
			if c.DisableFlagParsing {
				t.Errorf("shell command was shadowed by agent shortcut")
			}
			continue
		}
		if !c.DisableFlagParsing {
			t.Errorf("%s should disable Cobra flag parsing for agent arg pass-through", a.Kind)
		}
		for _, fl := range []string{"on", "new", "wall", "sync"} {
			if c.Flags().Lookup(fl) == nil {
				t.Errorf("%s missing --%s flag", a.Kind, fl)
			}
		}
	}
}

func TestParseAgentPrefixFlagsAndPassThrough(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantOn   string
		wantNew  bool
		wantWall string
		wantSync bool
		wantHelp bool
		wantRest []string
		wantErr  string
	}{
		{
			name:     "bare",
			args:     nil,
			wantRest: nil,
		},
		{
			name:     "agent prompt flag stops prefix parsing",
			args:     []string{"-p", "fix the tests", "--new"},
			wantRest: []string{"-p", "fix the tests", "--new"},
		},
		{
			name:     "agent resume passes straight through",
			args:     []string{"--resume"},
			wantRest: []string{"--resume"},
		},
		{
			name:     "client flags before agent flags",
			args:     []string{"--on", "my-vps", "--new", "--wall=process", "--sync", "-p", "hello", "--model", "opus"},
			wantOn:   "my-vps",
			wantNew:  true,
			wantWall: "process",
			wantSync: true,
			wantRest: []string{"-p", "hello", "--model", "opus"},
		},
		{
			name:     "double dash stops prefix parsing even for client flags",
			args:     []string{"--on", "box", "--", "--help", "--on", "other"},
			wantOn:   "box",
			wantRest: []string{"--help", "--on", "other"},
		},
		{
			name:     "leading help prints command help",
			args:     []string{"--on", "box", "--help"},
			wantOn:   "box",
			wantHelp: true,
		},
		{
			name:     "short -h prints command help",
			args:     []string{"-h"},
			wantHelp: true,
		},
		{
			name:     "positional word stops prefix parsing",
			args:     []string{"explain", "--on", "box"},
			wantRest: []string{"explain", "--on", "box"},
		},
		{
			name:    "missing --on value fails with usage error",
			args:    []string{"--on"},
			wantErr: "--on needs a value",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := Root()
			cmd := subcommand(root, "claude")
			if cmd == nil {
				t.Fatal("claude command missing")
			}
			rest, showHelp, err := parseAgentPrefix(cmd, tc.args)
			if tc.wantErr != "" {
				var ue *client.UserError
				if !errors.As(err, &ue) || ue.Kind != client.KindUsage || !strings.Contains(ue.Msg, tc.wantErr) {
					t.Fatalf("err = %v, want KindUsage containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if showHelp != tc.wantHelp {
				t.Errorf("showHelp = %v, want %v", showHelp, tc.wantHelp)
			}
			if !slices.Equal(rest, tc.wantRest) {
				t.Errorf("rest = %q, want %q", rest, tc.wantRest)
			}
			if got, _ := cmd.Flags().GetString("on"); got != tc.wantOn {
				t.Errorf("--on = %q, want %q", got, tc.wantOn)
			}
			if got, _ := cmd.Flags().GetBool("new"); got != tc.wantNew {
				t.Errorf("--new = %v, want %v", got, tc.wantNew)
			}
			if got, _ := cmd.Flags().GetString("wall"); got != tc.wantWall {
				t.Errorf("--wall = %q, want %q", got, tc.wantWall)
			}
			if got, _ := cmd.Flags().GetBool("sync"); got != tc.wantSync {
				t.Errorf("--sync = %v, want %v", got, tc.wantSync)
			}
		})
	}
}

func TestResolveAgentHostOrderAndMacOffer(t *testing.T) {
	t.Run("on flag wins over default_host and sole host", func(t *testing.T) {
		hosttest.New(t)
		hosts := []client.Host{
			{Name: "alpha", SSH: "dev@alpha"},
			{Name: "beta", SSH: "dev@beta"},
		}
		if err := client.SaveHosts(context.Background(), hosts); err != nil {
			t.Fatal(err)
		}
		settings := client.DefaultSettings()
		settings.DefaultHost = "alpha"

		h, err := resolveAgentHost(Root(), "claude", "beta", settings)
		if err != nil || h.Name != "beta" {
			t.Fatalf("--on beta = %+v, %v", h, err)
		}
		h, err = resolveAgentHost(Root(), "claude", "", settings)
		if err != nil || h.Name != "alpha" {
			t.Fatalf("default_host alpha = %+v, %v", h, err)
		}
	})

	t.Run("missing default_host reports clear error", func(t *testing.T) {
		hosttest.New(t)
		if err := client.SaveHosts(context.Background(), []client.Host{{Name: "alpha", SSH: "dev@alpha"}}); err != nil {
			t.Fatal(err)
		}
		settings := client.DefaultSettings()
		settings.DefaultHost = "ghost"
		_, err := resolveAgentHost(Root(), "claude", "", settings)
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Kind != client.KindNotFound || !strings.Contains(ue.Msg, `default_host "ghost"`) {
			t.Fatalf("err = %+v, want KindNotFound for default_host", err)
		}
	})

	t.Run("sole saved host picked automatically", func(t *testing.T) {
		hosttest.New(t)
		if err := client.SaveHosts(context.Background(), []client.Host{{Name: "solo", SSH: "dev@solo"}}); err != nil {
			t.Fatal(err)
		}
		h, err := resolveAgentHost(Root(), "claude", "", client.DefaultSettings())
		if err != nil || h.Name != "solo" {
			t.Fatalf("sole host = %+v, %v", h, err)
		}
	})

	t.Run("multiple hosts without default_host fails with usage", func(t *testing.T) {
		hosttest.New(t)
		if err := client.SaveHosts(context.Background(), []client.Host{
			{Name: "alpha", SSH: "dev@alpha"},
			{Name: "beta", SSH: "dev@beta"},
		}); err != nil {
			t.Fatal(err)
		}
		got, code := lineErr(t, "claude")
		if code != 2 || !strings.Contains(got, "claude needs a host: you have alpha, beta") ||
			!strings.Contains(got, brand.Name+" claude --on alpha") || !strings.Contains(got, "default_host") {
			t.Fatalf("multi-host error: exit %d\n%s", code, got)
		}
	})

	t.Run("no hosts on linux fails with no_hosts", func(t *testing.T) {
		hosttest.New(t)
		origGOOS := agentHostGOOS
		agentHostGOOS = func() string { return "linux" }
		t.Cleanup(func() { agentHostGOOS = origGOOS })

		got, code := lineErr(t, "claude")
		if code != 1 || !strings.Contains(got, "no hosts yet") || !strings.Contains(got, brand.Name+" setup") {
			t.Fatalf("linux no hosts: exit %d\n%s", code, got)
		}
	})

	t.Run("no hosts on macOS with input off fails with exit 4", func(t *testing.T) {
		hosttest.New(t)
		origGOOS := agentHostGOOS
		agentHostGOOS = func() string { return "darwin" }
		t.Cleanup(func() { agentHostGOOS = origGOOS })

		got, code := lineErr(t, "claude", "--no-input")
		if code != 4 || !strings.Contains(got, "host add --local --yes") {
			t.Fatalf("darwin --no-input: exit %d\n%s", code, got)
		}
	})

	t.Run("no hosts on macOS offers host add --local interactively", func(t *testing.T) {
		hosttest.New(t)
		t.Setenv(noInputEnv, "")
		origGOOS, origSetup := agentHostGOOS, agentSetupMac
		agentHostGOOS = func() string { return "darwin" }
		called := false
		agentSetupMac = func(*cobra.Command) error {
			called = true
			return client.SaveHost(context.Background(), client.Host{
				Name:    lima.DefaultMacName,
				SSH:     "lima-mac",
				Machine: &client.Machine{Provider: "lima", ID: brand.Name + "-mac"},
			})
		}
		t.Cleanup(func() { agentHostGOOS, agentSetupMac = origGOOS, origSetup })

		// Answer yes at a real terminal -> runs host add --local, then reaches
		// Dial (which stops cleanly because lima-mac is not a real SSH target,
		// proving the host resolved to lima.DefaultMacName).
		term, done := inTerminal(t, "claude", "--wall", "plain")
		term.WaitFor("Set up this Mac as a local host now? [Y/n] ")
		term.Type("y\r")
		_ = wait(t, done)
		if !called {
			t.Fatal("expected agentSetupMac to be called after answering yes")
		}
		if h, err := client.FindHost(lima.DefaultMacName); err != nil || h.Name != lima.DefaultMacName {
			t.Fatalf("expected %s host saved: %+v, %v", lima.DefaultMacName, h, err)
		}
	})

	t.Run("typo in --on suggests nearest saved host", func(t *testing.T) {
		hosttest.New(t)
		if err := client.SaveHosts(context.Background(), []client.Host{{Name: "box", SSH: "dev@box"}}); err != nil {
			t.Fatal(err)
		}
		got, code := lineErr(t, "claude", "--on", "boxe")
		if code != 3 || !strings.Contains(got, `Did you mean "box"?`) || !strings.Contains(got, brand.Name+" claude --on box") {
			t.Fatalf("--on typo: exit %d\n%s", code, got)
		}
	})
}

func TestConfigCheckDefaultHost(t *testing.T) {
	hosttest.New(t)
	writeConfigFiles(t, "default_host = \"box\"\n", "[[host]]\nname = \"box\"\nssh = \"dev@box\"\n")
	out, errOut, code := runConfigCheckMain(t, "config", "check")
	if code != 0 || errOut != "" || strings.Count(out, "no problems") != 2 {
		t.Fatalf("valid default_host: code=%d out=%q err=%q", code, out, errOut)
	}

	writeConfigFiles(t, "default_host = \"bad name\"\n", "")
	jout, _, code := runConfigCheckMain(t, "config", "check", "--json")
	if code != 1 {
		t.Fatalf("invalid default_host code=%d, want 1\n%s", code, jout)
	}
	var rep configReport
	if err := json.Unmarshal([]byte(jout), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Code != "bad_value" || rep.Findings[0].Line != 1 ||
		!strings.Contains(rep.Findings[0].Message, `default_host "bad name"`) {
		t.Fatalf("unexpected findings: %+v", rep.Findings)
	}
}

func TestAgentShortcutCompletion(t *testing.T) {
	completionFixture(t)
	out, errOut, err := runApart(t, cobra.ShellCompRequestCmd, "claude", "--on", "")
	if err != nil || !isQuietCompStderr(errOut) {
		t.Fatalf("__complete claude --on: err=%v stderr=%q", err, errOut)
	}
	if !strings.Contains(out, "atlas\t") || !strings.Contains(out, "box\t") {
		t.Errorf("expected saved hosts in completion:\n%s", out)
	}

	out, errOut, err = runApart(t, cobra.ShellCompRequestCmd, "codex", "--wall", "")
	if err != nil || !isQuietCompStderr(errOut) {
		t.Fatalf("__complete codex --wall: err=%v stderr=%q", err, errOut)
	}
	if !strings.Contains(out, "process\t") || !strings.Contains(out, "microvm\t") {
		t.Errorf("expected wall levels in completion:\n%s", out)
	}

	out, errOut, err = runApart(t, cobra.ShellCompRequestCmd, "claude", "--")
	if err != nil || !isQuietCompStderr(errOut) {
		t.Fatalf("__complete claude --: err=%v stderr=%q", err, errOut)
	}
	for _, fl := range []string{"--on", "--new", "--wall", "--sync"} {
		if !strings.Contains(out, fl+"\t") {
			t.Errorf("missing %s in completion:\n%s", fl, out)
		}
	}
}

func TestAgentShortcutEndToEndReuseNewArgsAndExitCode(t *testing.T) {
	th := newTestHost(t)
	t.Setenv(noInputEnv, "")

	// Install a fake `claude` binary into ~/.local/bin and expose it in the
	// login shell profile so the host's walledSearchPath finds it cleanly.
	binDir := filepath.Join(th.h.Home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeClaude := filepath.Join(binDir, "claude")
	script := `#!/bin/sh
echo "FAKE_CLAUDE_ARGS=$*"
code=0
stay=1
while [ $# -gt 0 ]; do
  case "$1" in
    --exit-code)
      code="$2"
      stay=0
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done
if [ "$stay" = "0" ]; then
  exit "$code"
fi
echo "FAKE_CLAUDE_READY"
exec sleep 60
`
	if err := os.WriteFile(fakeClaude, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	profileLine := "export PATH=\"" + binDir + ":$PATH\"\n"
	for _, rc := range []string{".profile", ".zprofile"} {
		if err := os.WriteFile(filepath.Join(th.h.Home, rc), []byte(profileLine), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	workDir := filepath.Join(t.TempDir(), "my-app")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	origGetwd := agentGetwd
	agentGetwd = func() (string, error) { return workDir, nil }
	t.Cleanup(func() { agentGetwd = origGetwd })

	origHooks := activeLocalHooks
	var syncCalls int
	var postOutcomes []localAttachOutcome
	activeLocalHooks = defaultLocalSessionHooks()
	activeLocalHooks.StartSync = func(_ context.Context, _ *cobra.Command, _ client.Host, _ client.Session, _ string) (localSyncHandle, error) {
		syncCalls++
		return nil, nil
	}
	activeLocalHooks.PostAttach = func(_ context.Context, _ *cobra.Command, out localAttachOutcome) error {
		postOutcomes = append(postOutcomes, out)
		return nil
	}
	t.Cleanup(func() { activeLocalHooks = origHooks })

	// 0. A one-shot agent-arg run in a fresh folder must NOT pin the exited
	// session to folder-sessions.json.
	term, done := inTerminal(t, "claude", "--wall", "plain", "--exit-code", "0")
	term.WaitFor("FAKE_CLAUDE_ARGS=")
	if err := wait(t, done); err != nil {
		t.Fatalf("one-shot claude run: %v\n%s", err, term.Output())
	}
	if rec, ok := client.LookupFolderSession(workDir, "claude", "box"); ok {
		t.Fatalf("one-shot run unexpectedly pinned folder session: %+v", rec)
	}

	// 1. First interactive run in workDir starts a session, records folder mapping, attaches, and runs hooks.
	term, done = inTerminal(t, "claude", "--wall", "plain", "--sync")
	term.WaitFor("FAKE_CLAUDE_READY")
	term.Type("\x1c") // Ctrl+\ to detach
	if err := wait(t, done); err != nil {
		t.Fatalf("first claude run: %v\n%s", err, term.Output())
	}
	rec1, ok := client.LookupFolderSession(workDir, "claude", "box")
	if !ok || rec1.SessionID == "" {
		t.Fatalf("expected folder session mapping after first run, got %+v, %v", rec1, ok)
	}
	if syncCalls != 1 || len(postOutcomes) != 2 || !postOutcomes[1].Detached || !postOutcomes[1].SyncEnabled {
		t.Fatalf("hooks: syncCalls=%d post=%+v", syncCalls, postOutcomes)
	}

	// 2. Running again in the same folder re-attaches to the same session ID.
	term, done = inTerminal(t, "claude")
	term.WaitFor("FAKE_CLAUDE_READY")
	term.Type("\x1c")
	if err := wait(t, done); err != nil {
		t.Fatalf("re-attach run: %v\n%s", err, term.Output())
	}
	rec2, ok := client.LookupFolderSession(workDir, "claude", "box")
	if !ok || rec2.SessionID != rec1.SessionID {
		t.Fatalf("expected same session %s on re-attach, got %+v", rec1.SessionID, rec2)
	}

	// 3. Passing --new starts a new session and updates the folder mapping.
	term, done = inTerminal(t, "claude", "--new", "--wall", "plain")
	term.WaitFor("FAKE_CLAUDE_READY")
	term.Type("\x1c")
	if err := wait(t, done); err != nil {
		t.Fatalf("--new run: %v\n%s", err, term.Output())
	}
	rec3, ok := client.LookupFolderSession(workDir, "claude", "box")
	if !ok || rec3.SessionID == rec1.SessionID {
		t.Fatalf("expected a new session ID after --new, still got %s", rec3.SessionID)
	}

	// 4. Passing agent args passes them through unchanged and exits with the agent's exit code.
	term, done = inTerminal(t, "claude", "--wall", "plain", "-p", "check-pass", "--exit-code", "42")
	term.WaitFor("FAKE_CLAUDE_ARGS=")
	err := wait(t, done)
	var se silentError
	if !errors.As(err, &se) || se.code != 42 {
		t.Fatalf("exit-code pass-through = %v, want silentError{42}\n%s", err, term.Output())
	}
	if out := string(term.Output()); !strings.Contains(out, "-p check-pass --exit-code 42") {
		t.Errorf("agent args not passed through verbatim:\n%s", out)
	}
	// Existing folder mapping stays pointed to rec3 because --new was not set.
	if recAfter, ok := client.LookupFolderSession(workDir, "claude", "box"); !ok || recAfter.SessionID != rec3.SessionID {
		t.Fatalf("agent-arg run disturbed folder mapping: got %+v, want %s", recAfter, rec3.SessionID)
	}

	// 5. Stopping the mapped session and running `claude` again wakes/resumes it automatically.
	okSaid(t, "stop", "box/"+rec3.SessionID)
	term, done = inTerminal(t, "claude")
	term.WaitFor("FAKE_CLAUDE_READY")
	term.Type("\x1c")
	if err := wait(t, done); err != nil {
		t.Fatalf("resume stopped mapped session: %v\n%s", err, term.Output())
	}
	if recResumed, ok := client.LookupFolderSession(workDir, "claude", "box"); !ok || recResumed.SessionID != rec3.SessionID {
		t.Fatalf("expected resumed session %s, got %+v", rec3.SessionID, recResumed)
	}

	// 6. Deleting the mapped session clears/invalidates it and the next run starts a fresh session.
	okSaid(t, "rm", "box/"+rec3.SessionID, "-y")
	if _, ok := client.LookupFolderSession(workDir, "claude", "box"); ok {
		t.Fatal("expected rm to clear folder session mapping")
	}
	// Also verify stale mapping recovery if the session disappeared outside rm.
	_ = client.RememberFolderSession(client.FolderSession{
		Folder:    workDir,
		Agent:     "claude",
		Host:      "box",
		SessionID: "dead2345",
		Name:      "stale",
	})
	term, done = inTerminal(t, "claude", "--wall", "plain")
	term.WaitFor("FAKE_CLAUDE_READY")
	term.Type("\x1c")
	if err := wait(t, done); err != nil {
		t.Fatalf("stale mapping recovery: %v\n%s", err, term.Output())
	}
	if rec4, ok := client.LookupFolderSession(workDir, "claude", "box"); !ok || rec4.SessionID == "dead2345" || rec4.SessionID == "" {
		t.Fatalf("expected fresh session ID after stale mapping, got %+v", rec4)
	}
}

func TestAgentShortcutWiresConfiguredSSHKeys(t *testing.T) {
	t.Run("untrusted host refuses configured sandbox.ssh_keys", func(t *testing.T) {
		newTestHost(t)
		t.Setenv(noInputEnv, "")
		writeConfigFiles(t, `
[sandbox]
ssh_keys = ["DEPLOY_KEY"]

[secrets.DEPLOY_KEY]
run = "printf 'fake-key'"
kind = "ssh-key"
`, "")
		// Keep box from newTestHost, ensure Trusted=false.
		h, err := client.FindHost("box")
		if err != nil {
			t.Fatal(err)
		}
		h.Trusted = false
		if err := client.SaveHosts(context.Background(), []client.Host{h}); err != nil {
			t.Fatal(err)
		}

		term, done := inTerminal(t, "claude", "--wall", "plain")
		term.WaitFor("Mark box trusted? [y/N]")
		term.Type("\r")
		err = wait(t, done)
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "grant_refused" {
			t.Fatalf("untrusted host err = %v, want grant_refused\n%s", err, term.Output())
		}
	})

	t.Run("plain secret with kind=ssh-key is refused", func(t *testing.T) {
		newTestHost(t)
		t.Setenv(noInputEnv, "")
		writeConfigFiles(t, `
[secrets.DEPLOY_KEY]
run = "printf 'fake-key'"
kind = "ssh-key"
`, "")
		h, err := client.FindHost("box")
		if err != nil {
			t.Fatal(err)
		}
		h.Trusted = true
		h.Secrets = []string{"DEPLOY_KEY"}
		if err := client.SaveHosts(context.Background(), []client.Host{h}); err != nil {
			t.Fatal(err)
		}

		term, done := inTerminal(t, "claude", "--wall", "plain")
		err = wait(t, done)
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "ssh_key_kind" {
			t.Fatalf("ssh-key in plain secrets err = %v, want ssh_key_kind\n%s", err, term.Output())
		}
	})

	t.Run("trusted host passes sandbox.ssh_keys into NewArgs", func(t *testing.T) {
		newTestHost(t)
		t.Setenv(noInputEnv, "")
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		block, err := ssh.MarshalPrivateKey(priv, "")
		if err != nil {
			t.Fatal(err)
		}
		keyPEM := strings.TrimSpace(string(pem.EncodeToMemory(block)))
		keyFile := filepath.Join(t.TempDir(), "deploy_ed25519")
		if err := os.WriteFile(keyFile, []byte(keyPEM+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeConfigFiles(t, fmt.Sprintf(`
[sandbox]
ssh_keys = ["DEPLOY_KEY"]

[secrets.DEPLOY_KEY]
run = "cat '%s'"
kind = "ssh-key"
`, keyFile), "")
		h, err := client.FindHost("box")
		if err != nil {
			t.Fatal(err)
		}
		h.Trusted = true
		if err := client.SaveHosts(context.Background(), []client.Host{h}); err != nil {
			t.Fatal(err)
		}

		origHooks := activeLocalHooks
		var captured client.NewArgs
		stopErr := errors.New("captured")
		activeLocalHooks = defaultLocalSessionHooks()
		activeLocalHooks.PrepareMirror = func(context.Context, *cobra.Command, client.Host, client.Settings, agents.Agent, string) (*localMirrorPlan, error) {
			return &localMirrorPlan{
				StartSession: func(_ context.Context, _ *client.Conn, _ client.Host, args client.NewArgs) (*client.Session, error) {
					captured = args
					return nil, stopErr
				},
			}, nil
		}
		t.Cleanup(func() { activeLocalHooks = origHooks })

		term, done := inTerminal(t, "claude", "--wall", "plain")
		err = wait(t, done)
		if !errors.Is(err, stopErr) {
			t.Fatalf("err = %v, want %v\n%s", err, stopErr, term.Output())
		}
		if !slices.Equal(captured.SSHKeys, []string{"DEPLOY_KEY"}) {
			t.Fatalf("captured.SSHKeys = %v, want [DEPLOY_KEY]", captured.SSHKeys)
		}
		if got := strings.TrimSpace(string(captured.Secrets["DEPLOY_KEY"])); got != keyPEM {
			t.Fatalf("captured DEPLOY_KEY secret did not match generated private key PEM")
		}
	})
}
