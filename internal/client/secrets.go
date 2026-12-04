package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// SecretTimeout is how long the command of one secret may run. It is long
// enough for a password manager that asks you to unlock it.
var SecretTimeout = 60 * time.Second

// maxSecret is the most a secret's command may print.
const maxSecret = 64 << 10

var secretNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ValidSecretName reports whether name is a valid environment variable name
// for a secret in config.toml.
func ValidSecretName(name string) bool { return secretNameRE.MatchString(name) }

// SecretNames is the host's own secrets, then the ones asked for, without repeats.
func SecretNames(h Host, asked []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, n := range append(append([]string(nil), h.Secrets...), asked...) {
		if n = strings.TrimSpace(n); n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// FetchSecrets runs the command of each named secret from config.toml on this
// computer, and returns the values, for one session's start. Nothing is
// written down. With a terminal, a command may ask for a password or a touch
// on it; without one it gets no input and its messages are dropped. No error
// holds a value or anything a command printed.
func FetchSecrets(ctx context.Context, s Settings, names []string, terminal bool) (map[string]api.Secret, error) {
	if len(names) == 0 {
		return nil, nil
	}
	out := make(map[string]api.Secret, len(names))
	for _, name := range names {
		if !secretNameRE.MatchString(name) {
			return nil, &UserError{Msg: fmt.Sprintf("%q cannot name a secret", name), Hint: "Use letters, digits and underscores, as in OPENAI_API_KEY.", Code: "bad_secret", Kind: KindUsage}
		}
		cfg, ok, err := s.SecretConfig(name)
		if err != nil {
			return nil, &UserError{Msg: err.Error(), Hint: configCheckHint(), Code: "bad_config", Kind: KindUsage}
		}
		command := ""
		if ok {
			command = cfg.Run
		}
		if command == "" {
			return nil, &UserError{Msg: fmt.Sprintf("no secret named %s in config.toml", name),
				Hint: fmt.Sprintf("Add %s = \"<the command that prints it>\" under [secrets] in %s.", name, storeFromContext(ctx).SettingsPath()), Code: "secret_not_found", Kind: KindNotFound}
		}
		v, err := runSecret(ctx, name, command, terminal)
		if err != nil {
			return nil, err
		}
		out[name] = v
	}
	return out, nil
}

// runBoundedShellCommand executes a local shell command with SecretTimeout,
// WaitDelay, context-carried stdio when allowTerminal is true, and an output
// cap of limit bytes.
func runBoundedShellCommand(ctx context.Context, command string, allowTerminal bool, limit int) (out []byte, overflow, timedOut bool, err error) {
	cctx, cancel := context.WithTimeout(ctx, SecretTimeout)
	defer cancel()
	shell := []string{"/bin/sh", "-c", command}
	if runtime.GOOS == "windows" {
		shell = []string{"cmd", "/C", command}
	}
	cmd := exec.CommandContext(cctx, shell[0], shell[1:]...)
	var stdout bytes.Buffer
	cmd.Stdout = &limitWriter{w: &stdout, n: limit}
	cmd.Stderr = io.Discard
	isolateTree := true
	if allowTerminal {
		st := StreamsFrom(ctx)
		cmd.Stdin, cmd.Stderr = st.In, st.Err
		if f, ok := st.In.(*os.File); ok && isTerminal(f) {
			isolateTree = false
		}
	}
	if runErr := runOwnedCmd(cmd, time.Second, isolateTree); runErr != nil {
		if ctx.Err() != nil {
			return nil, false, false, ctx.Err()
		}
		return nil, false, errors.Is(cctx.Err(), context.DeadlineExceeded), fmt.Errorf("run shell command: %w", runErr)
	}
	if stdout.Len() > limit {
		return nil, true, false, nil
	}
	return stdout.Bytes(), false, false, nil
}

// SecretFromCommand runs a command line on this machine, such as a keychain
// read, and returns what it prints, trimmed. The value is never printed: an
// error says only that the command failed.
func SecretFromCommand(ctx context.Context, line string) (string, error) {
	hint := "Run the command by hand, and check that it prints only the token."
	out, overflow, timedOut, err := runBoundedShellCommand(ctx, line, InputAllowed(ctx), maxSecret)
	if err != nil {
		if ctx.Err() != nil {
			return "", stoppedBefore("run the token command", ctx.Err())
		}
		if timedOut {
			return "", &UserError{Msg: fmt.Sprintf("the token command did not finish in %s", SecretTimeout), Hint: hint, Code: "token_command"}
		}
		return "", &UserError{Msg: "the token command failed (" + err.Error() + ")", Hint: hint, Code: "token_command"}
	}
	if overflow {
		return "", &UserError{Msg: "the token command printed more than 64 KiB", Hint: hint, Code: "token_command"}
	}
	tok := strings.TrimSpace(string(out))
	if tok == "" || strings.ContainsAny(tok, "\r\n") || strings.ContainsRune(tok, 0) {
		return "", &UserError{Msg: "the token command printed nothing, or more than one line", Hint: hint, Code: "token_command"}
	}
	return tok, nil
}

// runSecret runs one secret's command and returns what it printed, less one
// final line break.
func runSecret(ctx context.Context, name, command string, terminal bool) (api.Secret, error) {
	hint := fmt.Sprintf("Run the command of %s from config.toml yourself, to see what it says.", name)
	out, overflow, timedOut, err := runBoundedShellCommand(ctx, command, terminal, maxSecret)
	if err != nil {
		if ctx.Err() != nil {
			return "", stoppedBefore("read the secret "+name, ctx.Err())
		}
		if timedOut {
			return "", &UserError{Msg: fmt.Sprintf("the command of the secret %s did not finish in %s", name, SecretTimeout), Hint: hint, Code: "secret_command"}
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return "", &UserError{Msg: fmt.Sprintf("the command of the secret %s failed (exit code %d)", name, ee.ExitCode()), Hint: hint, Code: "secret_command"}
		}
		return "", &UserError{Msg: fmt.Sprintf("the command of the secret %s did not run", name), Hint: hint, Code: "secret_command"}
	}
	if overflow {
		return "", &UserError{Msg: fmt.Sprintf("the command of the secret %s printed more than 64 KiB", name), Hint: hint, Code: "secret_command"}
	}
	v := strings.TrimSuffix(strings.TrimSuffix(string(out), "\n"), "\r")
	switch {
	case v == "":
		return "", &UserError{Msg: fmt.Sprintf("the command of the secret %s printed nothing", name), Hint: hint, Code: "secret_command"}
	case strings.ContainsRune(v, 0):
		return "", &UserError{Msg: fmt.Sprintf("the command of the secret %s printed a NUL byte", name), Hint: hint, Code: "secret_command"}
	}
	return api.Secret(v), nil
}

// limitWriter keeps up to n bytes, and one more to show that there were more.
type limitWriter struct {
	w io.Writer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.n >= 0 {
		k := min(len(p), l.n+1)
		_, _ = l.w.Write(p[:k])
		l.n -= k
	}
	return len(p), nil
}

// MarkHostTrusted records that the connected host was marked trusted after
// dialling, without mutating c.Host concurrently with background lease and RPC
// readers.
func (c *Conn) MarkHostTrusted() {
	if c == nil {
		return
	}
	c.hostTrusted.Store(true)
}

// IsHostTrusted reports whether the host reached by c is trusted.
func (c *Conn) IsHostTrusted() bool {
	if c == nil {
		return false
	}
	return c.Host.Trusted || c.hostTrusted.Load()
}

func (c *Conn) effectiveHost() Host {
	h := c.Host
	if c.hostTrusted.Load() {
		h.Trusted = true
	}
	return h
}

// RequireSecrets enforces the host trust / on_hosts grant gate for outgoing
// session secrets and verifies that the host's helper can accept them. It loads
// config.toml strictly from c's Store so a broken config fails closed instead
// of dropping on_hosts restrictions.
func (c *Conn) RequireSecrets(a NewArgs) error {
	return c.RequireSecretsContext(context.Background(), a)
}

// RequireSecretsContext enforces the host trust / on_hosts grant gate using the
// Store attached to ctx (or c's Store / DefaultStore when none is attached).
// It loads config.toml strictly so a broken config fails closed.
func (c *Conn) RequireSecretsContext(ctx context.Context, a NewArgs) error {
	if len(a.Secrets) == 0 {
		return nil
	}
	s, err := c.storeFor(ctx).LoadSettingsStrict()
	if err != nil {
		return err
	}
	return c.RequireSecretsWithSettings(s, a)
}

// RequireSecretsWithSettings enforces the host trust / on_hosts grant gate for
// outgoing session secrets against already-loaded settings s and verifies that
// the host's helper can accept them.
func (c *Conn) RequireSecretsWithSettings(s Settings, a NewArgs) error {
	if len(a.Secrets) == 0 {
		return nil
	}
	if err := CheckSecretGrant(s, c.effectiveHost(), sortedSecretKeys(a.Secrets)); err != nil {
		return err
	}
	if c.HasFeature("secrets") {
		return nil
	}
	return &UserError{Msg: "the helper on " + c.Host.Name + " is too old for secrets", Hint: brand.Name + " host add " + ShellQuote(c.Host.Name) + " (updates the helper)", Code: "helper_old"}
}

func (c *Conn) store() *Store {
	if c != nil && c.Store != nil {
		return c.Store
	}
	return DefaultStore()
}

func (c *Conn) storeFor(ctx context.Context) *Store {
	if s := explicitStoreFromContext(ctx); s != nil {
		return s
	}
	return c.store()
}

func (c *Conn) requireSecretGrantCtx(ctx context.Context, secrets map[string]api.Secret) error {
	if len(secrets) == 0 {
		return nil
	}
	s, err := c.storeFor(ctx).LoadSettingsStrict()
	if err != nil {
		return err
	}
	return CheckSecretGrant(s, c.effectiveHost(), sortedSecretKeys(secrets))
}

func (c *Conn) requireCredentials(ctx context.Context, a NewArgs, checkSecretFeature bool) error {
	if len(a.Secrets) == 0 && len(a.SSHKeys) == 0 {
		return nil
	}
	s, err := c.storeFor(ctx).LoadSettingsStrict()
	if err != nil {
		return err
	}
	if len(a.Secrets) > 0 {
		if checkSecretFeature {
			if err := c.RequireSecretsWithSettings(s, a); err != nil {
				return err
			}
		} else if err := CheckSecretGrant(s, c.effectiveHost(), sortedSecretKeys(a.Secrets)); err != nil {
			return err
		}
	}
	if len(a.SSHKeys) > 0 {
		if err := c.requireSSHKeysWithSettingsAt(s, a, c.storeFor(ctx).SettingsPath()); err != nil {
			return err
		}
	}
	return nil
}
