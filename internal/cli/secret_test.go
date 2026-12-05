package cli

import (
	"bytes"
	"context"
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

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/schema"
)

// installFakeSecretTool places an executable fake `secret-tool` script on PATH
// that stores secrets by (service, account) in dir so tests can verify the
// complete store -> config.toml -> FetchSecrets lookup round-trip on Linux.
func installFakeSecretTool(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("fake secret-tool script is linux-only")
	}
	binDir := t.TempDir()
	storeDir := t.TempDir()
	script := filepath.Join(binDir, "secret-tool")
	body := `#!/bin/sh
set -eu
store_dir='` + storeDir + `'
cmd="${1:-}"
shift || true
if [ "$cmd" = "store" ]; then
  case "${1:-}" in --label=*) shift ;; esac
  service=""
  account=""
  while [ "$#" -ge 2 ]; do
    case "$1" in
      service) service="$2" ;;
      account) account="$2" ;;
    esac
    shift 2
  done
  cat > "$store_dir/${service}__${account}"
  exit 0
fi
if [ "$cmd" = "lookup" ]; then
  service=""
  account=""
  while [ "$#" -ge 2 ]; do
    case "$1" in
      service) service="$2" ;;
      account) account="$2" ;;
    esac
    shift 2
  done
  f="$store_dir/${service}__${account}"
  [ -f "$f" ] || exit 1
  cat "$f"
  exit 0
fi
exit 2
`
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func withStdinPipe(t *testing.T, content string) {
	t.Helper()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pw.WriteString(content); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()
	old := os.Stdin
	os.Stdin = pr
	t.Cleanup(func() {
		os.Stdin = old
		_ = pr.Close()
	})
}

func TestSecretSetStdinAndRoundTrip(t *testing.T) {
	hosttest.New(t)
	installFakeSecretTool(t)

	secretVal := "sk-ant-api03-roundtrip-secret-never-in-config"
	withStdinPipe(t, secretVal+"\n")

	out, errOut, code := mainRun(t, "secret", "set", "ANTHROPIC_API_KEY")
	if code != 0 || out != "" {
		t.Fatalf("secret set = exit %d, stdout=%q, stderr=%q", code, out, errOut)
	}
	if !strings.Contains(errOut, "Stored ANTHROPIC_API_KEY in your OS keychain") || !strings.Contains(errOut, "config check: ok") {
		t.Fatalf("unexpected stderr:\n%s", errOut)
	}
	if strings.Contains(errOut, secretVal) {
		t.Fatalf("stderr leaked secret value:\n%s", errOut)
	}

	// config.toml holds only the lookup command, never the secret value.
	rawCfg, err := os.ReadFile(client.SettingsPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCfg), secretVal) {
		t.Fatalf("config.toml contains secret value:\n%s", rawCfg)
	}

	// FetchSecrets executes the configured command and recovers the exact value.
	s, warn := client.LoadSettingsChecked()
	if warn != "" {
		t.Fatalf("LoadSettingsChecked warn = %q", warn)
	}
	got, err := client.FetchSecrets(context.Background(), s, []string{"ANTHROPIC_API_KEY"}, false)
	if err != nil {
		t.Fatalf("FetchSecrets: %v", err)
	}
	if string(got["ANTHROPIC_API_KEY"]) != secretVal {
		t.Fatalf("FetchSecrets recovered %q, want %q", string(got["ANTHROPIC_API_KEY"]), secretVal)
	}
}

func TestSecretSetJSONOutput(t *testing.T) {
	hosttest.New(t)
	installFakeSecretTool(t)

	secretVal := "ghp_json_test_token_never_printed"
	withStdinPipe(t, secretVal)

	out, errOut, code := mainRun(t, "secret", "set", "GITHUB_TOKEN", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("secret set --json = exit %d, stdout=%q, stderr=%q", code, out, errOut)
	}
	if strings.Contains(out, secretVal) {
		t.Fatalf("JSON stdout leaked secret value:\n%s", out)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid JSON %q: %v", out, err)
	}
	if doc["v"] != float64(1) || doc["name"] != "GITHUB_TOKEN" || doc["backend"] != "secret-service" ||
		doc["service"] != brand.Name || doc["account"] != "GITHUB_TOKEN" || doc["config_ok"] != true {
		t.Fatalf("unexpected JSON: %+v", doc)
	}
	if cmdStr, _ := doc["command"].(string); !strings.Contains(cmdStr, "secret-tool lookup") {
		t.Fatalf("unexpected command in JSON: %q", cmdStr)
	}
	if err := schema.ValidateCLIOutput("secret_set", []byte(out)); err != nil {
		t.Fatalf("secret set --json failed schema validation: %v\n%s", err, out)
	}
}

func TestSecretSetValidationAndErrors(t *testing.T) {
	hosttest.New(t)

	got, code := lineErr(t, "secret", "set", "bad-name")
	if code != 2 || !strings.Contains(got, `"bad-name" cannot name a secret`) {
		t.Fatalf("bad name: exit %d\n%s", code, got)
	}

	withStdinPipe(t, "\n")
	got, code = lineErr(t, "secret", "set", "EMPTY_KEY")
	if code != 2 || !strings.Contains(got, "EMPTY_KEY value is empty") {
		t.Fatalf("empty value: exit %d\n%s", code, got)
	}

	// Interactive TTY with --no-input refuses with exit 4.
	oldTerm := secretStdinIsTTY
	secretStdinIsTTY = func() bool { return true }
	t.Cleanup(func() { secretStdinIsTTY = oldTerm })

	got, code = lineErr(t, "secret", "set", "ANTHROPIC_API_KEY", "--no-input")
	if code != 4 || !strings.Contains(got, "needs a value on standard input") {
		t.Fatalf("TTY --no-input: exit %d\n%s", code, got)
	}
}

func TestSecretSetInteractivePrompt(t *testing.T) {
	hosttest.New(t)
	installFakeSecretTool(t)

	oldTerm, oldRead := secretStdinIsTTY, readSecretLine
	secretStdinIsTTY = func() bool { return true }
	readSecretLine = func(_ context.Context, _ io.Reader, echo io.Writer, q string) ([]byte, error) {
		_, _ = io.WriteString(echo, q+"\n")
		return []byte("prompted-secret-value"), nil
	}
	t.Cleanup(func() {
		secretStdinIsTTY = oldTerm
		readSecretLine = oldRead
	})

	out, errOut, code := mainRun(t, "secret", "set", "PROMPT_SECRET")
	if code != 0 || out != "" || !strings.Contains(errOut, "Enter value for PROMPT_SECRET:") {
		t.Fatalf("interactive secret set: exit %d out=%q err=%q", code, out, errOut)
	}
	if strings.Contains(errOut, "prompted-secret-value") {
		t.Fatalf("interactive stderr leaked secret: %q", errOut)
	}
	s, warn := client.LoadSettingsChecked()
	if warn != "" {
		t.Fatalf("LoadSettingsChecked warn = %q", warn)
	}
	got, err := client.FetchSecrets(context.Background(), s, []string{"PROMPT_SECRET"}, false)
	if err != nil || string(got["PROMPT_SECRET"]) != "prompted-secret-value" {
		t.Fatalf("FetchSecrets = %v, %v", got, err)
	}
}

func TestSecretSetHiddenPTYNoEchoEditAndCancel(t *testing.T) {
	t.Run("reads hidden value with backspace and never echoes secret", func(t *testing.T) {
		term := hosttest.NewTerminal(t, 80, 10)
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetContext(context.Background())
		cmd.SetIn(term.TTY)
		cmd.SetOut(&out)
		cmd.SetErr(term.TTY)
		t.Setenv(noInputEnv, "")

		type result struct {
			val []byte
			err error
		}
		ch := make(chan result, 1)
		go func() {
			v, err := readSecretValue(cmd, "HIDDEN_KEY")
			ch <- result{v, err}
		}()
		term.WaitFor("Enter value for HIDDEN_KEY: ")
		term.Type("secX\x7fret-val\r")
		select {
		case r := <-ch:
			if r.err != nil {
				t.Fatalf("readSecretValue: %v", r.err)
			}
			if string(r.val) != "secret-val" {
				t.Fatalf("got %q, want secret-val", string(r.val))
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out reading hidden secret")
		}
		if shownOut := string(term.Output()); strings.Contains(shownOut, "secret") || strings.Contains(shownOut, "secX") {
			t.Fatalf("terminal echoed hidden secret: %q", shownOut)
		}
	})

	t.Run("context cancel aborts hidden prompt with errInterrupted", func(t *testing.T) {
		term := hosttest.NewTerminal(t, 80, 10)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cmd := &cobra.Command{}
		cmd.SetContext(ctx)
		cmd.SetIn(term.TTY)
		cmd.SetOut(term.TTY)
		cmd.SetErr(term.TTY)
		t.Setenv(noInputEnv, "")

		errCh := make(chan error, 1)
		go func() {
			_, err := readSecretValue(cmd, "CANCEL_KEY")
			errCh <- err
		}()
		term.WaitFor("Enter value for CANCEL_KEY: ")
		cancel()
		select {
		case err := <-errCh:
			if !errors.Is(err, errInterrupted) {
				t.Fatalf("cancelled secret prompt err = %v, want errInterrupted", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("hidden secret prompt ignored context cancellation")
		}
	})

	t.Run("ctrl+c cancels hidden prompt without read_failed", func(t *testing.T) {
		term := hosttest.NewTerminal(t, 80, 10)
		cmd := &cobra.Command{}
		cmd.SetContext(context.Background())
		cmd.SetIn(term.TTY)
		cmd.SetOut(term.TTY)
		cmd.SetErr(term.TTY)
		t.Setenv(noInputEnv, "")

		errCh := make(chan error, 1)
		go func() {
			_, err := readSecretValue(cmd, "CTRLC_KEY")
			errCh <- err
		}()
		term.WaitFor("Enter value for CTRLC_KEY: ")
		term.Type("\x03")
		select {
		case err := <-errCh:
			if !isCancel(err) {
				t.Fatalf("ctrl+c secret prompt err = %v, want cancel", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("hidden secret prompt ignored Ctrl+C")
		}
	})
}

func TestAgentsLoginTokenValidationAndErrors(t *testing.T) {
	hosttest.New(t)

	// Unknown agent -> exit 3 with suggestion.
	got, code := lineErr(t, "agents", "login", "cluade", "--token")
	if code != 3 || !strings.Contains(got, `Did you mean "claude"?`) {
		t.Fatalf("unknown agent --token: exit %d\n%s", code, got)
	}

	// Host positional or --host conflicts with --token -> exit 2.
	for _, args := range [][]string{
		{"agents", "login", "claude", "box", "--token"},
		{"agents", "login", "claude", "--host", "box", "--token"},
	} {
		got, code = lineErr(t, args...)
		if code != 2 || !strings.Contains(got, "--token runs on this machine and takes no host") {
			t.Fatalf("%v: exit %d\n%s", args, code, got)
		}
	}

	// Agent without TokenLogin -> exit 2.
	got, code = lineErr(t, "agents", "login", "codex", "--token")
	if code != 2 || !strings.Contains(got, "codex does not support --token login") || !strings.Contains(got, brand.Name+" secret set") {
		t.Fatalf("codex --token: exit %d\n%s", code, got)
	}

	// Non-terminal / --no-input -> exit 4.
	got, code = lineErr(t, "agents", "login", "claude", "--token", "--no-input")
	if code != 4 || !strings.Contains(got, "needs an interactive terminal") || !strings.Contains(got, "CLAUDE_CODE_OAUTH_TOKEN") {
		t.Fatalf("--no-input: exit %d\n%s", code, got)
	}

	// Missing local claude binary -> exit 1 with helpful install + secret set hint.
	oldTerm, oldRunner := tokenLoginTerminal, tokenLoginRunner
	tokenLoginTerminal = func(*cobra.Command) bool { return true }
	tokenLoginRunner = func(context.Context, []string, string, io.Reader, io.Writer) ([]byte, error) {
		return nil, &exec.Error{Name: "claude", Err: exec.ErrNotFound}
	}
	t.Cleanup(func() {
		tokenLoginTerminal = oldTerm
		tokenLoginRunner = oldRunner
	})
	got, code = lineErr(t, "agents", "login", "claude", "--token")
	if code != 1 || !strings.Contains(got, "Claude Code is not installed on this machine") || !strings.Contains(got, brand.Name+" secret set CLAUDE_CODE_OAUTH_TOKEN") {
		t.Fatalf("missing claude: exit %d\n%s", code, got)
	}
}

func TestAgentsLoginClaudeTokenEndToEndPTY(t *testing.T) {
	hosttest.New(t)
	installFakeSecretTool(t)

	tok := "sk-ant-oat01-EndToEndClaudeSubToken_0123456789ABCDEFabcdef"
	binDir := t.TempDir()
	fakeClaude := filepath.Join(binDir, "claude")
	body := `#!/bin/sh
if [ "${1:-}" != "setup-token" ]; then
  exit 99
fi
printf 'Opening Claude sign-in in your browser...\r\n'
printf 'Your OAuth token (valid for 1 year):\r\n'
printf '\033[1m%s\033[0m\r\n' '` + tok + `'
printf 'Store this token securely.\r\n'
`
	if err := os.WriteFile(fakeClaude, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	oldTerm := tokenLoginTerminal
	tokenLoginTerminal = func(*cobra.Command) bool { return true }
	t.Cleanup(func() { tokenLoginTerminal = oldTerm })

	withStdinPipe(t, "")
	out, errOut, code := mainRun(t, "agents", "login", "claude", "--token")
	if code != 0 || out != "" {
		t.Fatalf("agents login claude --token: exit %d\nstdout=%q\nstderr=%q", code, out, errOut)
	}
	if strings.Contains(errOut, tok) || strings.Contains(errOut, "EndToEndClaudeSubToken") {
		t.Fatalf("token leaked to stderr:\n%s", errOut)
	}
	for _, want := range []string{
		"Opening Claude sign-in in your browser...",
		"[token captured]",
		"Stored CLAUDE_CODE_OAUTH_TOKEN in your OS keychain",
		"config check: ok",
		"Walled Claude Code sessions will bind CLAUDE_CODE_OAUTH_TOKEN automatically.",
	} {
		if !strings.Contains(errOut, want) {
			t.Errorf("missing %q in stderr:\n%s", want, errOut)
		}
	}

	// Verify config.toml has only the lookup command, and FetchSecrets recovers tok.
	rawCfg, err := os.ReadFile(client.SettingsPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCfg), tok) {
		t.Fatalf("token leaked into config.toml:\n%s", rawCfg)
	}
	s, warn := client.LoadSettingsChecked()
	if warn != "" {
		t.Fatalf("LoadSettingsChecked warn = %q", warn)
	}
	got, err := client.FetchSecrets(context.Background(), s, []string{"CLAUDE_CODE_OAUTH_TOKEN"}, false)
	if err != nil {
		t.Fatalf("FetchSecrets: %v", err)
	}
	if string(got["CLAUDE_CODE_OAUTH_TOKEN"]) != tok {
		t.Fatalf("FetchSecrets recovered %q, want %q", string(got["CLAUDE_CODE_OAUTH_TOKEN"]), tok)
	}

	// Verify `config check` passes cleanly.
	checkOut, checkErr, checkCode := mainRun(t, "config", "check")
	if checkCode != 0 || checkErr != "" || !strings.Contains(checkOut, "config.toml: no problems") {
		t.Fatalf("config check: exit %d out=%q err=%q", checkCode, checkOut, checkErr)
	}

	// Verify `secret set` completion suggests CLAUDE_CODE_OAUTH_TOKEN.
	compOut, compErr, compCode := mainRun(t, "__complete", "secret", "set", "CLAUDE")
	if compCode != 0 || !strings.Contains(compOut, "CLAUDE_CODE_OAUTH_TOKEN") {
		t.Fatalf("completion: exit %d out=%q err=%q", compCode, compOut, compErr)
	}

	// Verify runner error propagates cleanly without touching config.
	oldRunner := tokenLoginRunner
	tokenLoginRunner = func(context.Context, []string, string, io.Reader, io.Writer) ([]byte, error) {
		return nil, &client.UserError{Msg: "login aborted", Hint: "Try again.", Code: "token_login_failed"}
	}
	t.Cleanup(func() { tokenLoginRunner = oldRunner })
	var ue *client.UserError
	_, _, err = runApart(t, "agents", "login", "claude", "--token")
	if !errors.As(err, &ue) || ue.Code != "token_login_failed" {
		t.Fatalf("runner failure = %v, want token_login_failed", err)
	}
}
