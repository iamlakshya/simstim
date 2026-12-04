package client

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

// MaxSecretBytes is the maximum length of a secret value stored or fetched.
const MaxSecretBytes = maxSecret

// KeychainResult describes a secret stored in the OS keychain and wired into
// [secrets] in config.toml. It never holds the secret value itself.
type KeychainResult struct {
	Name    string `json:"name"`
	Backend string `json:"backend"`
	Service string `json:"service"`
	Account string `json:"account"`
	Command string `json:"command"`
	Config  string `json:"config"`
}

// Test hooks for OS keychain storage (code-design.md: last-resort test seams).
var (
	keychainGOOS     = runtime.GOOS
	keychainLookPath = exec.LookPath
	keychainRun      = runKeychainCommand
)

// KeychainService returns the keychain service attribute for this product.
func KeychainService() string { return brand.Name }

// KeychainLookupCommand returns the [secrets] lookup command and backend label
// for storing name with value on goOS without mutating the keychain or disk.
func KeychainLookupCommand(goOS, name string, value []byte) (command, backend string, err error) {
	return keychainLookupCommand(goOS, name, value, settingsPath())
}

func keychainLookupCommand(goOS, name string, value []byte, cfgPath string) (command, backend string, err error) {
	if err := ValidateSecretNameAndValue(name, value); err != nil {
		return "", "", err
	}
	service := KeychainService()
	switch goOS {
	case "darwin":
		cmd := fmt.Sprintf("security find-generic-password -s %s -a %s -w", service, name)
		if !isPrintableSingleLineASCII(value) {
			cmd += " | xxd -r -p"
		}
		return cmd, "keychain", nil
	case "linux":
		cmd := fmt.Sprintf("secret-tool lookup service %s account %s", service, name)
		return cmd, "secret-service", nil
	default:
		if cfgPath == "" {
			cfgPath = settingsPath()
		}
		return "", "", &UserError{
			Msg:  fmt.Sprintf("storing secrets in the OS keychain is not supported on %s yet", goOS),
			Hint: fmt.Sprintf("Add %s = \"<command>\" under [secrets] in %s.", name, cfgPath),
			Code: "keychain_unsupported",
		}
	}
}

// ReadSecretFromReader reads a secret value from r up to MaxSecretBytes, trims
// one trailing line break (CRLF or LF), and validates it against name.
func ReadSecretFromReader(r io.Reader, name string) ([]byte, error) {
	return ReadSecretFromReaderContext(context.Background(), r, name)
}

// ReadSecretFromReaderContext behaves like ReadSecretFromReader while stopping
// promptly if ctx is cancelled while waiting on r (for example, an open pipe).
func ReadSecretFromReaderContext(ctx context.Context, r io.Reader, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Read up to MaxSecretBytes+3 so a 64 KiB+1 secret followed by CRLF still
	// exceeds MaxSecretBytes after trimming one trailing line break.
	raw, err := readSecretBytesBounded(ctx, r, int64(MaxSecretBytes)+3)
	if err != nil {
		clear(raw)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &UserError{
			Msg:  fmt.Sprintf("could not read %s from standard input", name),
			Hint: fmt.Sprintf("Pipe the value on stdin to %s secret set %s.", brand.Name, name),
			Code: "read_failed",
		}
	}
	raw = TrimSecretLineBreak(raw)
	if err := ValidateSecretNameAndValue(name, raw); err != nil {
		clear(raw)
		return nil, err
	}
	return raw, nil
}

func readSecretBytesBounded(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {
	if ctx.Done() == nil {
		return readAllSecretInput(ctx, r, limit)
	}
	if d, ok := r.(interface{ SetReadDeadline(time.Time) error }); ok && d.SetReadDeadline(time.Time{}) == nil {
		var mu sync.Mutex
		done := false
		stop := context.AfterFunc(ctx, func() {
			mu.Lock()
			defer mu.Unlock()
			if !done {
				_ = d.SetReadDeadline(time.Now())
			}
		})
		defer func() {
			stop()
			mu.Lock()
			done = true
			_ = d.SetReadDeadline(time.Time{})
			mu.Unlock()
		}()
		return readAllSecretInput(ctx, r, limit)
	}
	if c, ok := r.(io.Closer); ok {
		var mu sync.Mutex
		done := false
		stop := context.AfterFunc(ctx, func() {
			mu.Lock()
			defer mu.Unlock()
			if !done {
				_ = c.Close()
			}
		})
		defer func() {
			stop()
			mu.Lock()
			done = true
			mu.Unlock()
		}()
		return readAllSecretInput(ctx, r, limit)
	}
	return readChunkedSecretInput(ctx, r, limit)
}

func readAllSecretInput(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit))
	if cerr := ctx.Err(); cerr != nil {
		clear(b)
		return nil, cerr
	}
	if err != nil {
		clear(b)
		return nil, fmt.Errorf("read secret input: %w", err)
	}
	return b, nil
}

func readChunkedSecretInput(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {
	var out []byte
	buf := make([]byte, 4096)
	defer clear(buf)
	var total int64
	for total < limit {
		if err := ctx.Err(); err != nil {
			clear(out)
			return nil, err
		}
		want := min(int64(len(buf)), limit-total)
		n, rerr := r.Read(buf[:want])
		if n > 0 {
			out = append(out, buf[:n]...)
			total += int64(n)
		}
		if errors.Is(rerr, io.EOF) {
			return out, nil
		}
		if rerr != nil {
			clear(out)
			return nil, fmt.Errorf("read secret input: %w", rerr)
		}
	}
	return out, nil
}

// TrimSecretLineBreak strips at most one trailing LF (and preceding CR).
func TrimSecretLineBreak(b []byte) []byte {
	b = bytes.TrimSuffix(b, []byte{'\n'})
	b = bytes.TrimSuffix(b, []byte{'\r'})
	return b
}

// ValidateSecretNameAndValue checks that name is a valid [secrets] key and
// value is non-empty, NUL-free and within MaxSecretBytes.
func ValidateSecretNameAndValue(name string, value []byte) error {
	if !ValidSecretName(name) {
		return &UserError{
			Msg:  fmt.Sprintf("%q cannot name a secret", name),
			Hint: "Use letters, digits and underscores, as in ANTHROPIC_API_KEY.",
			Code: "bad_secret",
			Kind: KindUsage,
		}
	}
	if len(value) == 0 {
		return &UserError{
			Msg:  fmt.Sprintf("secret %s value is empty", name),
			Hint: fmt.Sprintf("Provide a non-empty value for %s.", name),
			Code: "bad_secret",
			Kind: KindUsage,
		}
	}
	if len(value) > MaxSecretBytes {
		return &UserError{
			Msg:  fmt.Sprintf("secret %s exceeds the 64 KiB limit", name),
			Hint: "Use a secret value of 64 KiB or less.",
			Code: "bad_secret",
			Kind: KindUsage,
		}
	}
	if bytes.IndexByte(value, 0) >= 0 {
		return &UserError{
			Msg:  fmt.Sprintf("secret %s cannot contain a NUL byte", name),
			Hint: "Provide a text secret without NUL bytes.",
			Code: "bad_secret",
			Kind: KindUsage,
		}
	}
	return nil
}

// StoreSecretInKeychain writes value into the user's OS keychain under
// KeychainService()/name without exposing value in process arguments or files.
func StoreSecretInKeychain(ctx context.Context, name string, value []byte) (KeychainResult, error) {
	if err := ctx.Err(); err != nil {
		return KeychainResult{}, stoppedBefore("store the secret", err)
	}
	cfgPath := storeFromContext(ctx).SettingsPath()
	lookupCmd, backend, err := keychainLookupCommand(keychainGOOS, name, value, cfgPath)
	if err != nil {
		return KeychainResult{}, err
	}
	service := KeychainService()
	switch keychainGOOS {
	case "darwin":
		if err := storeMacKeychain(ctx, service, name, value, cfgPath); err != nil {
			return KeychainResult{}, err
		}
	case "linux":
		if err := storeLinuxKeychain(ctx, service, name, value, cfgPath); err != nil {
			return KeychainResult{}, err
		}
	}
	return KeychainResult{
		Name:    name,
		Backend: backend,
		Service: service,
		Account: name,
		Command: lookupCmd,
	}, nil
}

// SaveConfigSecret updates [secrets] in config.toml atomically under an
// exclusive file lock. When [secrets.NAME] is already a table, only its `run`
// field is updated so existing bindings (hosts, header, format, route,
// on_hosts, kind) stay intact.
func SaveConfigSecret(ctx context.Context, name, command string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", stoppedBefore("save config.toml", err)
	}
	if !ValidSecretName(name) {
		return "", &UserError{
			Msg:  fmt.Sprintf("%q cannot name a secret", name),
			Hint: "Use letters, digits and underscores, as in ANTHROPIC_API_KEY.",
			Code: "bad_secret",
			Kind: KindUsage,
		}
	}
	command = strings.TrimSpace(command)
	if command == "" {
		return "", &UserError{
			Msg:  fmt.Sprintf("lookup command for %s is empty", name),
			Hint: fmt.Sprintf("Provide a command that prints %s.", name),
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	unlock, err := lockConfigFileFor(ctx, "save config.toml")
	if err != nil {
		return "", err
	}
	defer unlock()

	return saveConfigSecretLocked(ctx, nil, name, command)
}

func saveConfigSecretLocked(ctx context.Context, doc map[string]any, name, command string) (string, error) {
	st := storeFromContext(ctx)
	if doc == nil {
		var err error
		doc, _, err = st.loadConfigMapStrictWithSettings()
		if err != nil {
			return "", err
		}
	}
	secrets := ensureSubTable(doc, "secrets")
	if tbl, ok := secrets[name].(map[string]any); ok {
		tbl["run"] = command
		delete(tbl, "command")
	} else {
		secrets[name] = command
	}
	if err := saveConfigMapFor(ctx, doc, "save config.toml"); err != nil {
		return "", err
	}
	return st.SettingsPath(), nil
}

// StoreAndConfigureSecret verifies config.toml is valid, stores value in the
// OS keychain, and writes the matching lookup command to [secrets] in
// config.toml under one cross-process config lock so concurrent updates cannot
// pair one secret value with another lookup command. No secret value is ever
// written to disk.
func StoreAndConfigureSecret(ctx context.Context, name string, value []byte) (KeychainResult, error) {
	if err := ValidateSecretNameAndValue(name, value); err != nil {
		return KeychainResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return KeychainResult{}, stoppedBefore("store the secret", err)
	}
	unlock, err := lockConfigFileFor(ctx, "save config.toml")
	if err != nil {
		return KeychainResult{}, err
	}
	defer unlock()

	st := storeFromContext(ctx)
	doc, _, err := st.loadConfigMapStrictWithSettings()
	if err != nil {
		return KeychainResult{}, err
	}
	res, err := StoreSecretInKeychain(ctx, name, value)
	if err != nil {
		return KeychainResult{}, err
	}
	cfgPath, err := saveConfigSecretLocked(ctx, doc, name, res.Command)
	if err != nil {
		return KeychainResult{}, err
	}
	res.Config = cfgPath
	return res, nil
}

func keychainCancelErr(ctx context.Context, err error) error {
	if err != nil {
		var se *StoppedError
		if errors.As(err, &se) {
			return err
		}
		if errors.Is(err, context.Canceled) {
			return stoppedBefore("store the secret", err)
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return stoppedBefore("store the secret", ctx.Err())
	}
	return nil
}

func storeMacKeychain(ctx context.Context, service, name string, value []byte, cfgPath string) error {
	if _, err := keychainLookPath("security"); err != nil {
		return &UserError{
			Msg:  "macOS security tool was not found on PATH",
			Hint: fmt.Sprintf("Check /usr/bin/security, or add %s under [secrets] in %s.", name, cfgPath),
			Code: "keychain_unavailable",
		}
	}
	// Pass the hex-encoded secret over stdin to `security -i` so the value
	// never appears in process arguments (ps) and needs no shell quoting.
	hexBuf := make([]byte, hex.EncodedLen(len(value)))
	hex.Encode(hexBuf, value)
	defer clear(hexBuf)

	var stdin bytes.Buffer
	fmt.Fprintf(&stdin, "add-generic-password -U -s %s -a %s -X ", service, name)
	stdin.Write(hexBuf)
	stdin.WriteByte('\n')
	raw := stdin.Bytes()
	defer clear(raw)

	stderr, err := keychainRun(ctx, "security", []string{"-i"}, raw)
	if cerr := keychainCancelErr(ctx, err); cerr != nil {
		return cerr
	}
	if err != nil || macSecurityFailed(stderr) {
		return &UserError{
			Msg:  fmt.Sprintf("could not store %s in the macOS Keychain", name),
			Hint: fmt.Sprintf("Unlock your login keychain (`security unlock-keychain`) and run the command again, or configure %s under [secrets] in %s.", name, cfgPath),
			Code: "keychain_store_failed",
		}
	}
	return nil
}

func storeLinuxKeychain(ctx context.Context, service, name string, value []byte, cfgPath string) error {
	if _, err := keychainLookPath("secret-tool"); err != nil {
		return &UserError{
			Msg:  "secret-tool is not installed",
			Hint: fmt.Sprintf("Install libsecret-tools (for example `sudo apt install libsecret-tools`), or add %s under [secrets] in %s using your password manager.", name, cfgPath),
			Code: "keychain_unavailable",
		}
	}
	buf := append([]byte(nil), value...)
	defer clear(buf)

	label := fmt.Sprintf("%s secret %s", brand.DisplayName, name)
	args := []string{"store", "--label=" + label, "service", service, "account", name}
	if _, err := keychainRun(ctx, "secret-tool", args, buf); err != nil {
		if cerr := keychainCancelErr(ctx, err); cerr != nil {
			return cerr
		}
		return &UserError{
			Msg:  fmt.Sprintf("could not store %s in the OS keychain with secret-tool", name),
			Hint: fmt.Sprintf("Make sure a Secret Service daemon (such as GNOME Keyring or KWallet) is running and unlocked, or add %s under [secrets] in %s.", name, cfgPath),
			Code: "keychain_store_failed",
		}
	}
	return nil
}

func runKeychainCommand(ctx context.Context, bin string, args []string, stdin []byte) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, SecretTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &limitWriter{w: &stderr, n: 8 << 10}
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if err != nil && errors.Is(cctx.Err(), context.Canceled) {
		return "", stoppedBefore("store the secret", cctx.Err())
	}
	return stderr.String(), err
}

func macSecurityFailed(stderr string) bool {
	s := strings.TrimSpace(stderr)
	return strings.Contains(s, "SecKeychain") || strings.Contains(s, "security:")
}

func isPrintableSingleLineASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}
