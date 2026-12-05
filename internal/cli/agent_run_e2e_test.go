package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	"github.com/iamlakshya/simstim/internal/client"
)

func TestRunEndToEndReuseNewArgsAndExitCode(t *testing.T) {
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
	term, done := inTerminal(t, "run", "--wall", "plain", "claude", "--exit-code", "0")
	term.WaitFor("FAKE_CLAUDE_ARGS=")
	if err := wait(t, done); err != nil {
		t.Fatalf("one-shot claude run: %v\n%s", err, term.Output())
	}
	if rec, ok, err := client.LookupFolderSession(workDir, "claude", "box"); err != nil || ok {
		t.Fatalf("one-shot run unexpectedly pinned folder session: %+v, %v", rec, err)
	}

	// 1. First interactive run in workDir starts a session, records folder mapping, attaches, and runs hooks.
	term, done = inTerminal(t, "run", "--wall", "plain", "--sync", "claude")
	term.WaitFor("FAKE_CLAUDE_READY")
	term.Type("\x1c") // Ctrl+\ to detach
	if err := wait(t, done); err != nil {
		t.Fatalf("first claude run: %v\n%s", err, term.Output())
	}
	rec1, ok, lerr := client.LookupFolderSession(workDir, "claude", "box")
	if lerr != nil || !ok || rec1.SessionID == "" {
		t.Fatalf("expected folder session mapping after first run, got %+v, %v, %v", rec1, ok, lerr)
	}
	if syncCalls != 1 || len(postOutcomes) != 2 || !postOutcomes[1].Detached || !postOutcomes[1].SyncEnabled {
		t.Fatalf("hooks: syncCalls=%d post=%+v", syncCalls, postOutcomes)
	}

	// 2. Running again in the same folder re-attaches to the same session ID.
	term, done = inTerminal(t, "run", "claude")
	term.WaitFor("FAKE_CLAUDE_READY")
	term.Type("\x1c")
	if err := wait(t, done); err != nil {
		t.Fatalf("re-attach run: %v\n%s", err, term.Output())
	}
	rec2, ok, lerr := client.LookupFolderSession(workDir, "claude", "box")
	if lerr != nil || !ok || rec2.SessionID != rec1.SessionID {
		t.Fatalf("expected same session %s on re-attach, got %+v, %v", rec1.SessionID, rec2, lerr)
	}

	// 3. Passing --new starts a new session and updates the folder mapping.
	term, done = inTerminal(t, "run", "--new", "--wall", "plain", "claude")
	term.WaitFor("FAKE_CLAUDE_READY")
	term.Type("\x1c")
	if err := wait(t, done); err != nil {
		t.Fatalf("--new run: %v\n%s", err, term.Output())
	}
	rec3, ok, lerr := client.LookupFolderSession(workDir, "claude", "box")
	if lerr != nil || !ok || rec3.SessionID == rec1.SessionID {
		t.Fatalf("expected a new session ID after --new, still got %s (err=%v)", rec3.SessionID, lerr)
	}

	// 4. Passing agent args passes them through unchanged and exits with the agent's exit code.
	term, done = inTerminal(t, "run", "--wall", "plain", "claude", "-p", "check-pass", "--exit-code", "42")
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
	if recAfter, ok, lerr := client.LookupFolderSession(workDir, "claude", "box"); lerr != nil || !ok || recAfter.SessionID != rec3.SessionID {
		t.Fatalf("agent-arg run disturbed folder mapping: got %+v, %v, want %s", recAfter, lerr, rec3.SessionID)
	}

	// 5. Stopping the mapped session and running `claude` again wakes/resumes it automatically.
	okSaid(t, "stop", "box/"+rec3.SessionID)
	term, done = inTerminal(t, "run", "claude")
	term.WaitFor("FAKE_CLAUDE_READY")
	term.Type("\x1c")
	if err := wait(t, done); err != nil {
		t.Fatalf("resume stopped mapped session: %v\n%s", err, term.Output())
	}
	if recResumed, ok, lerr := client.LookupFolderSession(workDir, "claude", "box"); lerr != nil || !ok || recResumed.SessionID != rec3.SessionID {
		t.Fatalf("expected resumed session %s, got %+v, %v", rec3.SessionID, recResumed, lerr)
	}

	// 6. Deleting the mapped session clears/invalidates it and the next run starts a fresh session.
	okSaid(t, "rm", "box/"+rec3.SessionID, "-y")
	if _, ok, lerr := client.LookupFolderSession(workDir, "claude", "box"); lerr != nil || ok {
		t.Fatalf("expected rm to clear folder session mapping: ok=%v err=%v", ok, lerr)
	}
	// Also verify stale mapping recovery if the session disappeared outside rm.
	_ = client.RememberFolderSession(client.FolderSession{
		Folder:    workDir,
		Agent:     "claude",
		Host:      "box",
		SessionID: "dead2345",
		Name:      "stale",
	})
	term, done = inTerminal(t, "run", "--wall", "plain", "claude")
	term.WaitFor("FAKE_CLAUDE_READY")
	term.Type("\x1c")
	if err := wait(t, done); err != nil {
		t.Fatalf("stale mapping recovery: %v\n%s", err, term.Output())
	}
	if rec4, ok, lerr := client.LookupFolderSession(workDir, "claude", "box"); lerr != nil || !ok || rec4.SessionID == "dead2345" || rec4.SessionID == "" {
		t.Fatalf("expected fresh session ID after stale mapping, got %+v, %v", rec4, lerr)
	}
}

func TestRunWiresConfiguredSSHKeys(t *testing.T) {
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

		term, done := inTerminal(t, "run", "--wall", "plain", "claude")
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

		term, done := inTerminal(t, "run", "--wall", "plain", "claude")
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

		term, done := inTerminal(t, "run", "--wall", "plain", "claude")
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
