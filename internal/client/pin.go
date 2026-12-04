package client

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/brand"
)

// PinSource says where a host's pinned SSH key came from.
type PinSource int

const (
	// PinFromKnownHosts means the user's own OpenSSH settings trusted the key.
	PinFromKnownHosts PinSource = iota + 1
	// PinFromFlag means the key matched --host-key.
	PinFromFlag
	// PinOnFirstUse means the key was accepted on first use (prompt, --yes or host create).
	PinOnFirstUse
	// PinExisting means the host already had a pinned key.
	PinExisting
)

// String names the pin source for progress messages.
func (s PinSource) String() string {
	switch s {
	case PinFromKnownHosts:
		return "from your known_hosts"
	case PinFromFlag:
		return "matched --host-key"
	case PinOnFirstUse:
		return "on first use"
	case PinExisting:
		return "already pinned"
	default:
		return ""
	}
}

// PinOptions configures PinHostKey.
type PinOptions struct {
	// HostKey is an expected SHA256:... fingerprint from --host-key.
	HostKey string
	// AcceptFirstUse pins an unknown host key without asking (--yes or host create).
	AcceptFirstUse bool
	// Interactive allows ssh to ask the user at the terminal on first use.
	Interactive bool
}

// PinResult reports what PinHostKey pinned.
type PinResult struct {
	Fingerprint  string
	Fingerprints []string
	Source       PinSource
	// Created is true when this call wrote a new pin file.
	Created bool
}

// HostKeyAlias is the per-host alias stored in the host's private known_hosts file.
func HostKeyAlias(name string) string { return brand.Name + "-" + name }

// PinPath returns the path to a host's private known_hosts file.
func PinPath(name string) (string, error) { return DefaultStore().PinPath(name) }

// HasPin reports whether a host has a private known_hosts pin file under s.
func (s *Store) HasPin(name string) bool {
	p, err := s.PinPath(name)
	if err != nil {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// HasPin delegates to the default Store.
func HasPin(name string) bool { return DefaultStore().HasPin(name) }

// RemovePin deletes a host's private known_hosts pin file under s if it exists.
// It runs cleanup even if ctx was cancelled, so a failed host add leaves no pin.
func (s *Store) RemovePin(ctx context.Context, name string) error {
	p, err := s.PinPath(name)
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return &UserError{
			Msg:  fmt.Sprintf("cannot prepare pinned host key directory %s: %v", dir, err),
			Hint: fmt.Sprintf("Check permissions on %s and try again.", dir),
			Code: "cleanup_failed",
		}
	}
	unlock, err := lockPathContext(context.WithoutCancel(ctx), p+".lock", 10*time.Second, true)
	if err != nil {
		return &UserError{
			Msg:  fmt.Sprintf("cannot lock pinned host key %s: %v", p, err),
			Hint: "Wait for the other operation to finish and try again.",
			Code: "cleanup_failed",
		}
	}
	defer unlock()
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &UserError{
			Msg:  fmt.Sprintf("cannot remove pinned host key %s: %v", p, err),
			Hint: fmt.Sprintf("Remove %s and try again.", p),
			Code: "cleanup_failed",
		}
	}
	return nil
}

// RemovePin delegates to the default Store.
func RemovePin(ctx context.Context, name string) error { return DefaultStore().RemovePin(ctx, name) }

const maxPinFileBytes = 256 << 10

// PinnedFingerprints reads the SHA256 fingerprints pinned for a host under s.
func (s *Store) PinnedFingerprints(name string) ([]string, error) {
	p, err := s.PinPath(name)
	if err != nil {
		return nil, err
	}
	b, err := readBoundedRegularFile(p, maxPinFileBytes)
	if err != nil {
		return nil, fmt.Errorf("read the pinned host key %s: %w", p, err)
	}
	keys := parseKnownHostKeys(b)
	if len(keys) == 0 {
		return nil, fmt.Errorf("no valid host keys in %s", p)
	}
	return fingerprintsOf(keys), nil
}

// PinnedFingerprints delegates to the default Store.
func PinnedFingerprints(name string) ([]string, error) {
	return DefaultStore().PinnedFingerprints(name)
}

// NormalizeHostKey validates a SHA256:... fingerprint and returns its canonical form.
func NormalizeHostKey(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	rest, ok := strings.CutPrefix(s, "SHA256:")
	if !ok || rest == "" {
		return "", badHostKeyError(raw)
	}
	rest = strings.TrimRight(rest, "=")
	b, err := base64.RawStdEncoding.DecodeString(rest)
	if err != nil || len(b) != 32 {
		return "", badHostKeyError(raw)
	}
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(b), nil
}

func badHostKeyError(raw string) error {
	return &UserError{
		Msg:  fmt.Sprintf("%q is not a SHA256 host key fingerprint", raw),
		Hint: "Pass a fingerprint starting with SHA256: from ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub.",
		Code: "bad_host_key",
		Kind: KindUsage,
	}
}

// sshKnowsOption asks the system ssh once whether it recognises an option,
// without connecting anywhere.
func sshKnowsOption(opt string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", "-G", "-F", os.DevNull, "-o", "BatchMode=yes", "-o", opt, "--", "probe.invalid")
	cmd.WaitDelay = sshWaitDelay
	return cmd.Run() == nil
}

var (
	sshKnowsKnownHostsCommand = sync.OnceValue(func() bool { return sshKnowsOption("KnownHostsCommand=none") })
	sshKnowsNoHostAuthProxy   = sync.OnceValue(func() bool { return sshKnowsOption("NoHostAuthenticationForProxyCommand=no") })
)

// quoteSSHPath quotes a path for OpenSSH's UserKnownHostsFile when it holds spaces.
func quoteSSHPath(p string) string {
	if strings.ContainsAny(p, " \t") {
		return `"` + p + `"`
	}
	return p
}

// pinArgs returns the command-line options that enforce a host's pinned key
// under s, or nil when the host has no pin file yet.
func (s *Store) pinArgs(h Host, verbose bool) ([]string, error) {
	if !s.HasPin(h.Name) {
		return nil, nil
	}
	p, err := s.PinPath(h.Name)
	if err != nil {
		return nil, err
	}
	opts := []string{
		"-o", "HostKeyAlias=" + HostKeyAlias(h.Name),
		"-o", "UserKnownHostsFile=" + quoteSSHPath(p),
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "GlobalKnownHostsFile=none",
		"-o", "VerifyHostKeyDNS=no",
		"-o", "NoHostAuthenticationForLocalhost=no",
		"-o", "CheckHostIP=no",
		"-o", "FingerprintHash=sha256",
	}
	if !verbose {
		opts = append(opts, "-o", "LogLevel=ERROR")
	}
	if sshKnowsKnownHostsCommand() {
		opts = append(opts, "-o", "KnownHostsCommand=none")
	}
	if sshKnowsNoHostAuthProxy() {
		opts = append(opts, "-o", "NoHostAuthenticationForProxyCommand=no")
	}
	return opts, nil
}

// PinHostKey pins the SSH host key of h into its private known_hosts file.
// It never replaces an existing pin: only ApplyRekey replaces one.
func PinHostKey(ctx context.Context, h Host, opts PinOptions) (PinResult, error) {
	st := storeFromContext(ctx)
	if _, err := st.PinPath(h.Name); err != nil {
		return PinResult{}, err
	}
	var wantFP string
	if opts.HostKey != "" {
		var err error
		if wantFP, err = NormalizeHostKey(opts.HostKey); err != nil {
			return PinResult{}, err
		}
	}
	if st.HasPin(h.Name) {
		fps, err := st.PinnedFingerprints(h.Name)
		if err != nil {
			return PinResult{}, &UserError{
				Msg:  fmt.Sprintf("cannot read the pinned host key of %s: %v", h.Name, err),
				Hint: fmt.Sprintf("%s host rekey %s", brand.Name, ShellWord(h.Name)),
				Code: "host_key_unreadable",
				Kind: KindRefused,
			}
		}
		if wantFP != "" && !slices.Contains(fps, wantFP) {
			return PinResult{}, &UserError{
				Msg:  fmt.Sprintf("%s is already pinned to %s, which does not match --host-key %s", h.Name, fps[0], wantFP),
				Hint: fmt.Sprintf("%s host rekey %s --host-key %s", brand.Name, ShellWord(h.Name), ShellWord(wantFP)),
				Code: "host_key_mismatch",
				Kind: KindRefused,
			}
		}
		return PinResult{Fingerprint: fps[0], Fingerprints: fps, Source: PinExisting}, nil
	}
	if wantFP != "" {
		keys, err := matchHostKeyFlag(ctx, h, wantFP)
		if err != nil {
			return PinResult{}, err
		}
		return saveNewPin(ctx, h, keys, wantFP, PinFromFlag)
	}
	return pinFromOpenSSH(ctx, h, opts)
}

// FetchRekeyKeys fetches the current public key(s) from h without touching
// any existing pin. If wantHostKey is set, only the matching key is returned.
func FetchRekeyKeys(ctx context.Context, h Host, wantHostKey string) ([]ssh.PublicKey, []string, error) {
	if _, err := storeFromContext(ctx).PinPath(h.Name); err != nil {
		return nil, nil, err
	}
	if wantHostKey != "" {
		wantFP, err := NormalizeHostKey(wantHostKey)
		if err != nil {
			return nil, nil, err
		}
		keys, err := matchHostKeyFlag(ctx, h, wantFP)
		if err != nil {
			return nil, nil, err
		}
		return keys, fingerprintsOf(keys), nil
	}
	if err := checkRevoked(ctx, h, ""); err != nil {
		return nil, nil, err
	}
	keys, err := fetchHostKeys(ctx, h, "")
	if err != nil {
		return nil, nil, err
	}
	return keys, fingerprintsOf(keys), nil
}

// ApplyRekey resets a saved host's trusted flag to false (decision 0062),
// writes keys as the new pinned host keys of h, and stops its shared SSH
// connection so the new pin takes effect immediately.
func ApplyRekey(ctx context.Context, h Host, keys []ssh.PublicKey) ([]string, error) {
	st := storeFromContext(ctx)
	saved, err := st.FindHost(h.Name)
	if err != nil {
		var un *UnknownNameError
		if !errors.As(err, &un) {
			return nil, err
		}
	} else if saved.Trusted {
		updated := saved
		updated.Trusted = false
		if err := st.SaveHostIfUnchanged(ctx, &saved, updated); err != nil {
			return nil, err
		}
	}
	if err := replacePinFile(ctx, h.Name, keys); err != nil {
		return nil, err
	}
	(&SSH{Host: h, Store: explicitStoreFromContext(ctx)}).ExitMaster(ctx)
	return fingerprintsOf(keys), nil
}

func saveNewPin(ctx context.Context, h Host, keys []ssh.PublicKey, wantFP string, src PinSource) (PinResult, error) {
	fps, created, err := createPinFile(ctx, h.Name, keys, wantFP)
	if err != nil {
		return PinResult{}, err
	}
	if !created {
		return PinResult{Fingerprint: fps[0], Fingerprints: fps, Source: PinExisting, Created: false}, nil
	}
	(&SSH{Host: h, Store: explicitStoreFromContext(ctx)}).ExitMaster(ctx)
	return PinResult{Fingerprint: fps[0], Fingerprints: fps, Source: src, Created: true}, nil
}

func matchHostKeyFlag(ctx context.Context, h Host, wantFP string) ([]ssh.PublicKey, error) {
	keys, err := fetchHostKeys(ctx, h, wantFP)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if ssh.FingerprintSHA256(k) == wantFP {
			if err := checkRevoked(ctx, h, hostKeyAlgFor(k)); err != nil {
				return nil, err
			}
			return []ssh.PublicKey{k}, nil
		}
	}
	shown := fingerprintsOf(keys)
	return nil, &UserError{
		Msg:  fmt.Sprintf("%s did not show host key %s (it showed %s)", h.Name, wantFP, strings.Join(shown, ", ")),
		Hint: "Check the fingerprint on the host with ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub.",
		Code: "host_key_mismatch",
		Kind: KindRefused,
	}
}

func pinFromOpenSSH(ctx context.Context, h Host, opts PinOptions) (PinResult, error) {
	keys, verifiedFP, status, sshErr := checkUserTrust(ctx, h)
	switch status {
	case trustTrusted:
		wantFP := ""
		if len(keys) == 0 {
			if verifiedFP == "" {
				return PinResult{}, &UserError{
					Msg:  fmt.Sprintf("could not verify which host key OpenSSH trusted for %s", h.Name),
					Hint: fmt.Sprintf("Check the key on %s (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub), then pass --host-key SHA256:… to pin it.", h.Name),
					Code: "host_key_mismatch",
					Kind: KindRefused,
				}
			}
			var err error
			if keys, err = matchHostKeyFlag(ctx, h, verifiedFP); err != nil {
				return PinResult{}, err
			}
			wantFP = verifiedFP
		}
		return saveNewPin(ctx, h, keys, wantFP, PinFromKnownHosts)
	case trustRevoked:
		return PinResult{}, revokedError(h)
	case trustChanged:
		return PinResult{}, &UserError{
			Msg:  "your SSH known_hosts has a different key for " + h.Name,
			Hint: fmt.Sprintf("Check the key on %s (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub), then pass --host-key SHA256:… if it is right.", h.Name),
			Code: "host_key_changed",
			Kind: KindRefused,
		}
	case trustUnknown:
		if opts.AcceptFirstUse {
			keys, err := fetchHostKeys(ctx, h, "")
			if err != nil {
				return PinResult{}, err
			}
			return saveNewPin(ctx, h, keys, "", PinOnFirstUse)
		}
		if opts.Interactive && InputAllowed(ctx) {
			keys, err := askHostKey(ctx, h)
			if err != nil {
				return PinResult{}, err
			}
			return saveNewPin(ctx, h, keys, "", PinOnFirstUse)
		}
		return PinResult{}, &UserError{
			Msg:  fmt.Sprintf("the host key of %s is not in your SSH known_hosts, and input is off", h.Name),
			Hint: fmt.Sprintf("%s host add %s --host-key SHA256:… (or --yes to pin on first use)", brand.Name, ShellWord(h.Name)),
			Code: "needs_answer",
			Kind: KindNeedsAnswer,
		}
	default:
		return PinResult{}, sshErr
	}
}

var sha256FingerprintRE = regexp.MustCompile(`SHA256:[A-Za-z0-9+/]{43}`)

// hostKeyChangedError turns an OpenSSH host-key failure on a host pinned under
// s into the user error of spec 14.14 (exit code 5).
func (s *Store) hostKeyChangedError(h Host, stderr string) *UserError {
	if !s.HasPin(h.Name) {
		return nil
	}
	if classifyHostKeyStderr(stderr) == trustError {
		return nil
	}
	pinned := "unknown"
	if fps, err := s.PinnedFingerprints(h.Name); err == nil && len(fps) > 0 {
		pinned = fps[0]
	}
	shown := ""
	if _, after, ok := strings.Cut(stderr, "sent by the remote host is"); ok {
		shown = sha256FingerprintRE.FindString(after)
	}
	if shown == "" {
		shown = sha256FingerprintRE.FindString(stderr)
	}
	msg := fmt.Sprintf("%s's host key changed: %s was pinned, and the host showed a different key", h.Name, pinned)
	if shown != "" {
		msg = fmt.Sprintf("%s's host key changed: %s was pinned, and the host shows %s", h.Name, pinned, shown)
	}
	return &UserError{
		Msg:  msg,
		Hint: fmt.Sprintf("Run %s host rekey %s only if you reinstalled %s, or do not connect.", brand.Name, ShellWord(h.Name), h.Name),
		Code: "host_key_changed",
		Kind: KindRefused,
	}
}

func hostKeyChangedError(h Host, stderr string) *UserError {
	return DefaultStore().hostKeyChangedError(h, stderr)
}

// ForwardError turns a failed forward ssh command into a user error under s,
// keeping a changed-host-key refusal (exit code 5).
func (s *Store) ForwardError(h Host, err error, stderr string) error {
	var ee *exec.ExitError
	if asExit(err, &ee) && ee.ExitCode() == 255 {
		if ke := s.hostKeyChangedError(h, stderr); ke != nil {
			return ke
		}
	}
	return &UserError{
		Msg:  "the forward stopped: " + err.Error(),
		Hint: "Check that the local port is free, then try again.",
		Code: "forward_failed",
	}
}

// ForwardErrorContext turns a failed forward ssh command into a user error
// using the Store carried in ctx, keeping a changed-host-key refusal.
func ForwardErrorContext(ctx context.Context, h Host, err error, stderr string) error {
	return storeFromContext(ctx).ForwardError(h, err, stderr)
}

// ForwardError turns a failed forward ssh command into a user error, keeping
// a changed-host-key refusal (exit code 5).
func ForwardError(h Host, err error, stderr string) error {
	return DefaultStore().ForwardError(h, err, stderr)
}
