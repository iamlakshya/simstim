package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/iamlakshya/simstim/internal/brand"
)

func writePinFile(ctx context.Context, name string, keys []ssh.PublicKey) error {
	_, _, err := writePinFileLocked(ctx, name, keys, "", false)
	return err
}

func createPinFile(ctx context.Context, name string, keys []ssh.PublicKey, wantFP string) ([]string, bool, error) {
	return writePinFileLocked(ctx, name, keys, wantFP, false)
}

func replacePinFile(ctx context.Context, name string, keys []ssh.PublicKey) error {
	_, _, err := writePinFileLocked(ctx, name, keys, "", true)
	return err
}

func writePinFileLocked(ctx context.Context, name string, keys []ssh.PublicKey, wantFP string, replace bool) ([]string, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, stoppedBefore("save the pinned host key", err)
	}
	p, err := storeFromContext(ctx).PinPath(name)
	if err != nil {
		return nil, false, err
	}
	keys = sortKeys(keys)
	if len(keys) == 0 {
		return nil, false, fmt.Errorf("no host keys to pin for %s", name)
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, fmt.Errorf("make %s: %w", dir, err)
	}
	unlock, err := lockPathContext(ctx, p+".lock", 10*time.Second, true)
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	fps := fingerprintsOf(keys)
	if !replace {
		if existing, exists, err := checkExistingPinUnderLock(p, name, fps, wantFP); err != nil {
			return nil, false, err
		} else if exists {
			return existing, false, nil
		}
	}
	alias := HostKeyAlias(name)
	var b strings.Builder
	fmt.Fprintf(&b, "# Pinned host key for %s. Managed by %s.\n", name, brand.Name)
	for _, k := range keys {
		b.WriteString(knownhosts.Line([]string{alias}, k))
		b.WriteByte('\n')
	}
	if err := writePrivateAtomicContext(ctx, p, []byte(b.String())); err != nil {
		if ctx.Err() != nil {
			return nil, false, stoppedBefore("save the pinned host key", ctx.Err())
		}
		return nil, false, fmt.Errorf("save the pinned host key: %w", err)
	}
	return fps, true, nil
}

func checkExistingPinUnderLock(p, name string, newFPs []string, wantFP string) ([]string, bool, error) {
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, &UserError{
			Msg:  fmt.Sprintf("cannot read the pinned host key of %s: %v", name, err),
			Hint: fmt.Sprintf("%s host rekey %s", brand.Name, ShellWord(name)),
			Code: "host_key_unreadable",
			Kind: KindRefused,
		}
	}
	existing := parseKnownHostKeys(raw)
	if len(existing) == 0 {
		return nil, false, &UserError{
			Msg:  fmt.Sprintf("cannot read the pinned host key of %s: no valid host keys in %s", name, p),
			Hint: fmt.Sprintf("%s host rekey %s", brand.Name, ShellWord(name)),
			Code: "host_key_unreadable",
			Kind: KindRefused,
		}
	}
	existingFPs := fingerprintsOf(existing)
	if wantFP != "" {
		if !slices.Contains(existingFPs, wantFP) {
			return nil, false, &UserError{
				Msg:  fmt.Sprintf("%s is already pinned to %s, which does not match --host-key %s", name, existingFPs[0], wantFP),
				Hint: fmt.Sprintf("%s host rekey %s --host-key %s", brand.Name, ShellWord(name), ShellWord(wantFP)),
				Code: "host_key_mismatch",
				Kind: KindRefused,
			}
		}
		return existingFPs, true, nil
	}
	if !slices.Equal(existingFPs, newFPs) {
		return nil, false, &UserError{
			Msg:  fmt.Sprintf("%s is already pinned to %s, which does not match %s", name, existingFPs[0], newFPs[0]),
			Hint: fmt.Sprintf("%s host rekey %s", brand.Name, ShellWord(name)),
			Code: "host_key_mismatch",
			Kind: KindRefused,
		}
	}
	return existingFPs, true, nil
}

func parseKnownHostKeys(data []byte) []ssh.PublicKey {
	var out []ssh.PublicKey
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		marker, _, pub, _, _, err := ssh.ParseKnownHosts(line)
		if err != nil || marker != "" || pub == nil {
			continue
		}
		if cert, ok := pub.(*ssh.Certificate); ok {
			pub = cert.Key
		}
		out = append(out, pub)
	}
	return sortKeys(out)
}

func parseAuthorizedKeys(data []byte) []ssh.PublicKey {
	var out []ssh.PublicKey
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil || pub == nil {
			continue
		}
		if cert, ok := pub.(*ssh.Certificate); ok {
			pub = cert.Key
		}
		out = append(out, pub)
	}
	return sortKeys(out)
}

func sortKeys(keys []ssh.PublicKey) []ssh.PublicKey {
	seen := map[string]bool{}
	out := make([]ssh.PublicKey, 0, len(keys))
	for _, k := range keys {
		if k == nil {
			continue
		}
		fp := ssh.FingerprintSHA256(k)
		if !seen[fp] {
			seen[fp] = true
			out = append(out, k)
		}
	}
	slices.SortFunc(out, func(a, b ssh.PublicKey) int {
		if ra, rb := keyRank(a.Type()), keyRank(b.Type()); ra != rb {
			return ra - rb
		}
		return strings.Compare(ssh.FingerprintSHA256(a), ssh.FingerprintSHA256(b))
	})
	return out
}

func keyRank(typ string) int {
	switch {
	case typ == ssh.KeyAlgoED25519:
		return 0
	case strings.HasPrefix(typ, "ecdsa-"):
		return 1
	case typ == ssh.KeyAlgoRSA:
		return 2
	default:
		return 3
	}
}

func fingerprintsOf(keys []ssh.PublicKey) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = ssh.FingerprintSHA256(k)
	}
	return out
}

func hasFingerprint(keys []ssh.PublicKey, want string) bool {
	return slices.Contains(fingerprintsOf(keys), want)
}
