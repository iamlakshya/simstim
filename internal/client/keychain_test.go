package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func withKeychainHooks(t *testing.T, goOS string, lookPath func(string) (string, error), run func(context.Context, string, []string, []byte) (string, error)) {
	t.Helper()
	oldOS, oldLook, oldRun := keychainGOOS, keychainLookPath, keychainRun
	keychainGOOS, keychainLookPath, keychainRun = goOS, lookPath, run
	t.Cleanup(func() {
		keychainGOOS, keychainLookPath, keychainRun = oldOS, oldLook, oldRun
	})
}

func TestKeychainLookupCommand(t *testing.T) {
	t.Run("darwin single-line printable ASCII", func(t *testing.T) {
		cmd, backend, err := KeychainLookupCommand("darwin", "CLAUDE_CODE_OAUTH_TOKEN", []byte("sk-ant-oat01-abcdefghijklmnopqrstuv"))
		if err != nil {
			t.Fatalf("KeychainLookupCommand: %v", err)
		}
		want := "security find-generic-password -s " + brand.Name + " -a CLAUDE_CODE_OAUTH_TOKEN -w"
		if cmd != want || backend != "keychain" {
			t.Fatalf("got (%q, %q), want (%q, keychain)", cmd, backend, want)
		}
	})

	t.Run("darwin multiline uses xxd decode", func(t *testing.T) {
		cmd, backend, err := KeychainLookupCommand("darwin", "MULTI_SECRET", []byte("line1\nline2"))
		if err != nil {
			t.Fatalf("KeychainLookupCommand: %v", err)
		}
		want := "security find-generic-password -s " + brand.Name + " -a MULTI_SECRET -w | xxd -r -p"
		if cmd != want || backend != "keychain" {
			t.Fatalf("got (%q, %q), want (%q, keychain)", cmd, backend, want)
		}
	})

	t.Run("linux secret-tool", func(t *testing.T) {
		cmd, backend, err := KeychainLookupCommand("linux", "ANTHROPIC_API_KEY", []byte("sk-ant-api03-test"))
		if err != nil {
			t.Fatalf("KeychainLookupCommand: %v", err)
		}
		want := "secret-tool lookup service " + brand.Name + " account ANTHROPIC_API_KEY"
		if cmd != want || backend != "secret-service" {
			t.Fatalf("got (%q, %q), want (%q, secret-service)", cmd, backend, want)
		}
	})

	t.Run("unsupported OS", func(t *testing.T) {
		_, _, err := KeychainLookupCommand("windows", "ANTHROPIC_API_KEY", []byte("val"))
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "keychain_unsupported" {
			t.Fatalf("err = %+v, want keychain_unsupported", err)
		}
	})
}

func TestStoreSecretInKeychainUnsupportedOSUsesContextualStorePath(t *testing.T) {
	st := NewStore(Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir()})
	ctx := WithStore(t.Context(), st)
	withKeychainHooks(t, "windows",
		func(string) (string, error) { return "", errors.New("unused") },
		func(context.Context, string, []string, []byte) (string, error) {
			t.Fatal("unexpected keychain command on unsupported OS")
			return "", nil
		},
	)
	_, err := StoreSecretInKeychain(ctx, "API_KEY", []byte("secret-value"))
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "keychain_unsupported" {
		t.Fatalf("err = %#v, want keychain_unsupported", err)
	}
	if !strings.Contains(ue.Hint, st.SettingsPath()) {
		t.Fatalf("hint = %q, want contextual config path %q", ue.Hint, st.SettingsPath())
	}
}

func TestValidateSecretNameAndValue(t *testing.T) {
	cases := []struct {
		name string
		val  []byte
		code string
	}{
		{"bad-name", []byte("val"), "bad_secret"},
		{"123BAD", []byte("val"), "bad_secret"},
		{"GOOD_NAME", nil, "bad_secret"},
		{"GOOD_NAME", []byte("has\x00nul"), "bad_secret"},
		{"GOOD_NAME", bytes.Repeat([]byte("a"), MaxSecretBytes+1), "bad_secret"},
	}
	for _, tc := range cases {
		err := ValidateSecretNameAndValue(tc.name, tc.val)
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != tc.code || ue.Kind != KindUsage {
			t.Errorf("ValidateSecretNameAndValue(%q, len=%d) = %+v, want KindUsage/%s", tc.name, len(tc.val), err, tc.code)
		}
	}
}

func TestReadSecretFromReaderSizeLimits(t *testing.T) {
	exact := bytes.Repeat([]byte("a"), MaxSecretBytes)
	got, err := ReadSecretFromReader(bytes.NewReader(append(append([]byte(nil), exact...), '\r', '\n')), "GOOD_NAME")
	if err != nil {
		t.Fatalf("exact 64 KiB + CRLF rejected: %v", err)
	}
	if len(got) != MaxSecretBytes {
		t.Fatalf("len = %d, want %d", len(got), MaxSecretBytes)
	}

	// 64 KiB + 1 byte followed by CRLF must fail the size check rather than
	// being truncated to 64 KiB by LimitReader.
	overWithCRLF := append(bytes.Repeat([]byte("a"), MaxSecretBytes+1), '\r', '\n')
	if _, err := ReadSecretFromReader(bytes.NewReader(overWithCRLF), "GOOD_NAME"); err == nil {
		t.Fatal("64 KiB + 1 byte + CRLF was unexpectedly accepted")
	}

	// 64 KiB + CRLF + trailing data must also fail the size check.
	overTrailing := append(append(bytes.Repeat([]byte("a"), MaxSecretBytes), '\r', '\n'), 'x')
	if _, err := ReadSecretFromReader(bytes.NewReader(overTrailing), "GOOD_NAME"); err == nil {
		t.Fatal("64 KiB + CRLF + extra byte was unexpectedly accepted")
	}

	// Cancelling on an io.PipeReader closes the reader synchronously without
	// leaking a goroutine that consumes subsequent input.
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, rerr := ReadSecretFromReaderContext(ctx, pr, "GOOD_NAME")
		errCh <- rerr
	}()
	if _, err := pw.Write([]byte("partial-secret")); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("ReadSecretFromReaderContext(io.Pipe cancel) = %v, want context.Canceled", err)
	}
	if _, err := pw.Write([]byte("after-cancel")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write after cancel = %v, want io.ErrClosedPipe (no leaked reader)", err)
	}

	// Cancelling on a deadline-capable OS pipe interrupts Read synchronously and
	// restores the read deadline to zero before returning.
	if runtime.GOOS != "windows" {
		osR, osW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = osR.Close()
			_ = osW.Close()
		})
		entered := make(chan struct{})
		wrapped := &notifyDeadlineFile{File: osR, entered: entered}
		octx, ocancel := context.WithCancel(context.Background())
		oErrCh := make(chan error, 1)
		go func() {
			_, rerr := ReadSecretFromReaderContext(octx, wrapped, "GOOD_NAME")
			oErrCh <- rerr
		}()
		<-entered
		ocancel()
		if err := <-oErrCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("ReadSecretFromReaderContext(os.Pipe cancel) = %v, want context.Canceled", err)
		}
		go func() {
			_, _ = osW.Write([]byte("fresh-secret\n"))
			_ = osW.Close()
		}()
		resumed, err := ReadSecretFromReaderContext(context.Background(), osR, "GOOD_NAME")
		if err != nil || string(resumed) != "fresh-secret" {
			t.Fatalf("subsequent read after cancel = (%q, %v), want fresh-secret", string(resumed), err)
		}
	}

	// Non-interruptible wrappers over a blocking pipe (bufio.Reader, io.LimitedReader)
	// must be rejected immediately under a cancellable context instead of hanging in Read.
	for _, tc := range []struct {
		name string
		wrap func(io.Reader) io.Reader
	}{
		{"bufio.Reader", func(r io.Reader) io.Reader { return bufio.NewReader(r) }},
		{"io.LimitedReader", func(r io.Reader) io.Reader { return io.LimitReader(r, 1024) }},
	} {
		t.Run("rejects non-interruptible "+tc.name, func(t *testing.T) {
			npr, npw := io.Pipe()
			defer npr.Close()
			defer npw.Close()
			cctx, ccancel := context.WithCancel(context.Background())
			defer ccancel()

			_, err := ReadSecretFromReaderContext(cctx, tc.wrap(npr), "GOOD_NAME")
			var ue *UserError
			if !errors.As(err, &ue) || ue.Code != "read_failed" || !strings.Contains(ue.Msg, "must support closing or read deadlines") {
				t.Fatalf("ReadSecretFromReaderContext(%s) = %#v, want UserError{Code:read_failed} naming interruptible requirement", tc.name, err)
			}
		})
	}
}

type notifyDeadlineFile struct {
	*os.File
	entered chan struct{}
}

func (n *notifyDeadlineFile) Read(p []byte) (int, error) {
	if n.entered != nil {
		close(n.entered)
		n.entered = nil
	}
	return n.File.Read(p)
}

func TestStoreSecretInKeychainDarwin(t *testing.T) {
	secretVal := []byte("sk-ant-oat01-super-secret-value-never-in-argv")
	var gotBin string
	var gotArgs []string
	var gotStdin string

	withKeychainHooks(t, "darwin",
		func(name string) (string, error) {
			if name != "security" {
				t.Fatalf("LookPath(%q), want security", name)
			}
			return "/usr/bin/security", nil
		},
		func(_ context.Context, bin string, args []string, stdin []byte) (string, error) {
			gotBin = bin
			gotArgs = append([]string(nil), args...)
			gotStdin = string(stdin)
			return "", nil
		},
	)

	res, err := StoreSecretInKeychain(context.Background(), "CLAUDE_CODE_OAUTH_TOKEN", secretVal)
	if err != nil {
		t.Fatalf("StoreSecretInKeychain: %v", err)
	}
	if gotBin != "security" || strings.Join(gotArgs, " ") != "-i" {
		t.Fatalf("invoked %s %v, want security -i", gotBin, gotArgs)
	}
	for _, a := range gotArgs {
		if strings.Contains(a, string(secretVal)) {
			t.Fatalf("secret leaked into argv: %q", a)
		}
	}
	wantLine := "add-generic-password -U -s " + brand.Name + " -a CLAUDE_CODE_OAUTH_TOKEN -X " + hex.EncodeToString(secretVal) + "\n"
	if gotStdin != wantLine {
		t.Fatalf("stdin = %q, want %q", gotStdin, wantLine)
	}
	if res.Backend != "keychain" || !strings.Contains(res.Command, "security find-generic-password") {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestStoreSecretInKeychainDarwinStderrFailure(t *testing.T) {
	withKeychainHooks(t, "darwin",
		func(string) (string, error) { return "/usr/bin/security", nil },
		func(context.Context, string, []string, []byte) (string, error) {
			return "security: SecKeychainItemCreateFromContent: User interaction is not allowed.\n", nil
		},
	)
	_, err := StoreSecretInKeychain(context.Background(), "ANTHROPIC_API_KEY", []byte("sk-secret-val"))
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "keychain_store_failed" {
		t.Fatalf("err = %+v, want keychain_store_failed", err)
	}
	if strings.Contains(ue.Msg, "sk-secret-val") || strings.Contains(ue.Hint, "sk-secret-val") {
		t.Fatalf("error leaked secret: %+v", ue)
	}
}

func TestStoreSecretInKeychainLinux(t *testing.T) {
	secretVal := []byte("ghp_secret_value_never_in_argv")
	var gotBin string
	var gotArgs []string
	var gotStdin string

	withKeychainHooks(t, "linux",
		func(name string) (string, error) {
			if name != "secret-tool" {
				t.Fatalf("LookPath(%q), want secret-tool", name)
			}
			return "/usr/bin/secret-tool", nil
		},
		func(_ context.Context, bin string, args []string, stdin []byte) (string, error) {
			gotBin = bin
			gotArgs = append([]string(nil), args...)
			gotStdin = string(stdin)
			return "", nil
		},
	)

	res, err := StoreSecretInKeychain(context.Background(), "GITHUB_TOKEN", secretVal)
	if err != nil {
		t.Fatalf("StoreSecretInKeychain: %v", err)
	}
	if gotBin != "secret-tool" {
		t.Fatalf("bin = %q, want secret-tool", gotBin)
	}
	joined := strings.Join(gotArgs, " ")
	if strings.Contains(joined, string(secretVal)) {
		t.Fatalf("secret leaked into argv: %q", joined)
	}
	if !strings.Contains(joined, "store --label="+brand.DisplayName+" secret GITHUB_TOKEN service "+brand.Name+" account GITHUB_TOKEN") {
		t.Fatalf("unexpected args: %v", gotArgs)
	}
	if gotStdin != string(secretVal) {
		t.Fatalf("stdin = %q, want %q", gotStdin, string(secretVal))
	}
	if res.Backend != "secret-service" || res.Command != "secret-tool lookup service "+brand.Name+" account GITHUB_TOKEN" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestStoreSecretInKeychainLinuxMissingTool(t *testing.T) {
	withKeychainHooks(t, "linux",
		func(string) (string, error) { return "", errors.New("not found") },
		func(context.Context, string, []string, []byte) (string, error) {
			t.Fatal("should not run when secret-tool is missing")
			return "", nil
		},
	)
	_, err := StoreSecretInKeychain(context.Background(), "GITHUB_TOKEN", []byte("tok"))
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "keychain_unavailable" || !strings.Contains(ue.Hint, "libsecret-tools") {
		t.Fatalf("err = %+v, want keychain_unavailable with libsecret-tools hint", err)
	}
}

func TestStoreAndConfigureSecretWritesAndPreservesTable(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)

	withKeychainHooks(t, "linux",
		func(string) (string, error) { return "/usr/bin/secret-tool", nil },
		func(context.Context, string, []string, []byte) (string, error) { return "", nil },
	)

	// 1. Fresh config.toml writes [secrets] string entry and never the secret value.
	secretVal := []byte("sk-ant-oat01-never-on-disk-1234567890")
	res, err := StoreAndConfigureSecret(context.Background(), "CLAUDE_CODE_OAUTH_TOKEN", secretVal)
	if err != nil {
		t.Fatalf("StoreAndConfigureSecret: %v", err)
	}
	raw, err := os.ReadFile(res.Config)
	if err != nil {
		t.Fatalf("read config.toml: %v", err)
	}
	if strings.Contains(string(raw), string(secretVal)) {
		t.Fatalf("secret value written to config.toml:\n%s", raw)
	}
	s, warn := LoadSettingsChecked()
	if warn != "" {
		t.Fatalf("LoadSettingsChecked warn = %q", warn)
	}
	cfg, ok, err := s.SecretConfig("CLAUDE_CODE_OAUTH_TOKEN")
	if err != nil || !ok || cfg.Run != res.Command {
		t.Fatalf("SecretConfig = (%+v, %v, %v), want run=%q", cfg, ok, err, res.Command)
	}

	// 2. Existing [secrets.ACME_TOKEN] table preserves hosts, header, on_hosts and drops old `command` alias.
	cfgPath := filepath.Join(cfgHome, brand.Name, "config.toml")
	existing := `
[secrets.ACME_TOKEN]
command = "old-cmd"
hosts = ["api.acme.example"]
header = "X-Api-Key"
on_hosts = ["my-vps"]
`
	if err := os.WriteFile(cfgPath, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	res2, err := StoreAndConfigureSecret(context.Background(), "ACME_TOKEN", []byte("acme-secret"))
	if err != nil {
		t.Fatalf("StoreAndConfigureSecret table update: %v", err)
	}
	s2, warn2 := LoadSettingsChecked()
	if warn2 != "" {
		t.Fatalf("LoadSettingsChecked warn = %q", warn2)
	}
	cfg2, ok, err := s2.SecretConfig("ACME_TOKEN")
	if err != nil || !ok {
		t.Fatalf("SecretConfig(ACME_TOKEN) = (%+v, %v, %v)", cfg2, ok, err)
	}
	if cfg2.Run != res2.Command || strings.Join(cfg2.Hosts, ",") != "api.acme.example" || cfg2.Header != "X-Api-Key" || strings.Join(cfg2.OnHosts, ",") != "my-vps" {
		t.Fatalf("table bindings lost: %+v", cfg2)
	}

	// 3. Broken config.toml stops before calling the keychain.
	if err := os.WriteFile(cfgPath, []byte("[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	called := false
	withKeychainHooks(t, "linux",
		func(string) (string, error) { called = true; return "/usr/bin/secret-tool", nil },
		func(context.Context, string, []string, []byte) (string, error) { called = true; return "", nil },
	)
	_, err = StoreAndConfigureSecret(context.Background(), "GITHUB_TOKEN", []byte("tok"))
	var ue *UserError
	if !errors.As(err, &ue) || ue.Kind != KindUsage {
		t.Fatalf("broken config err = %+v, want KindUsage", err)
	}
	if called {
		t.Fatal("keychain was touched despite broken config.toml")
	}
}
