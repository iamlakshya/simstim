// Package release holds the trusted SSH release signing keys and pure-Go
// verification helpers for release checksums and signatures.
package release

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/hiddeco/sshsig"
	"golang.org/x/crypto/ssh"
)

// Signers are the keys that sign releases' checksums.txt, as allowed-signers
// lines, one line for each key. A signature by any of them passes. During a
// key rotation the new key is listed beside the old one, until a release that
// the new key signed ships (docs/contributing/releasing.md). It is the same
// list as .github/release-signers and install.sh's; a test keeps them equal.
const Signers = `release namespaces="file" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGyv3BRbYeIpUvqwia5q4CuqngP+aUzouWZ8x73U2LOy`

const (
	tryUseReleaseLine     = `Use "release <key-type> <base64-key>" in allowed-signers.`
	tryCheckSignersFormat = "Check the allowed-signers file format."
	tryCheckSignerKey     = "Check the SSH public key in allowed-signers."
	tryPassReleaseSigner  = "Pass an allowed-signers file with at least one release key."
)

// Sentinel errors returned by VerifySignature so callers can wrap them with
// domain-specific messages and Try: hints without duplicating sshsig checks.
var (
	ErrSignatureDecode   = errors.New("decode sshsig")
	ErrNamespaceMismatch = errors.New("signature namespace mismatch")
	ErrUnsupportedHash   = errors.New("unsupported signature hash algorithm")
	ErrSignatureMismatch = errors.New("signature did not match any trusted key")
)

// ParseSigners extracts the trusted SSH public keys from an allowed-signers
// text block such as .github/release-signers or Signers.
//
// Lines must name the "release" principal and carry no unsupported options.
// Well-formed namespaces=... options are validated for syntax and ignored for
// matching here so callers verifying envelopes in a dedicated namespace (such
// as the slot launcher) bind directly to their explicit namespace parameter.
func ParseSigners(signersText string) ([]ssh.PublicKey, error) {
	return parseSigners(signersText, "", false)
}

func parseSigners(signersText, namespace string, enforceNamespace bool) ([]ssh.PublicKey, error) {
	var keys []ssh.PublicKey
	for _, line := range strings.Split(signersText, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "release" {
			return nil, fmt.Errorf("release: malformed signer line %q. Try: %s", line, tryUseReleaseLine)
		}
		idx := 1
		allowed := true
		if opt, ok := strings.CutPrefix(fields[idx], "namespaces="); ok {
			patterns, err := parseNamespacesOpt(opt)
			if err != nil {
				return nil, err
			}
			idx++
			if enforceNamespace {
				allowed = namespaceMatches(patterns, namespace)
			}
		}
		if idx+1 >= len(fields) {
			return nil, fmt.Errorf("release: signer line missing public key: %q. Try: %s", line, tryCheckSignersFormat)
		}
		keyLine := strings.Join(fields[idx:], " ")
		pub, _, options, _, err := ssh.ParseAuthorizedKey([]byte(keyLine))
		if err != nil {
			return nil, fmt.Errorf("release: parse signer key: %w. Try: %s", err, tryCheckSignerKey)
		}
		if len(options) > 0 {
			return nil, fmt.Errorf("release: unsupported signer options %q. Try: %s", strings.Join(options, ","), tryUseReleaseLine)
		}
		if allowed {
			keys = append(keys, pub)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("release: no matching release signer keys configured. Try: %s", tryPassReleaseSigner)
	}
	return keys, nil
}

func parseNamespacesOpt(rawOpt string) ([]string, error) {
	if len(rawOpt) < 2 || !strings.HasPrefix(rawOpt, `"`) || !strings.HasSuffix(rawOpt, `"`) {
		return nil, fmt.Errorf("release: malformed namespaces option %q. Try: %s", rawOpt, tryCheckSignersFormat)
	}
	list := rawOpt[1 : len(rawOpt)-1]
	if strings.Contains(list, `"`) {
		return nil, fmt.Errorf("release: unsupported option after namespaces in %q. Try: %s", rawOpt, tryCheckSignersFormat)
	}
	if list == "" {
		return nil, fmt.Errorf("release: empty namespaces option. Try: %s", tryCheckSignersFormat)
	}
	parts := strings.Split(list, ",")
	for _, p := range parts {
		if p == "" || p == "!" {
			return nil, fmt.Errorf("release: malformed namespace pattern %q. Try: %s", rawOpt, tryCheckSignersFormat)
		}
	}
	return parts, nil
}

// namespaceMatches implements OpenSSH match_pattern_list semantics for
// comma-separated namespace patterns: a matching '!' exclusion always rejects
// regardless of order, and '*' / '?' wildcards match any sequence or single
// byte respectively.
func namespaceMatches(patterns []string, want string) bool {
	matched := false
	for _, p := range patterns {
		if neg, ok := strings.CutPrefix(p, "!"); ok {
			if matchWildcard(neg, want) {
				return false
			}
			continue
		}
		if matchWildcard(p, want) {
			matched = true
		}
	}
	return matched
}

// matchWildcard implements OpenSSH match_pattern: '*' matches zero or more
// bytes and '?' matches any single byte.
func matchWildcard(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		switch {
		case pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]):
			pi++
			si++
		case pi < len(pattern) && pattern[pi] == '*':
			starIdx = pi
			matchIdx = si
			pi++
		case starIdx != -1:
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		default:
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

// VerifySignature verifies an ASCII-armored SSH signature sig over data
// against keys in the required namespace using github.com/hiddeco/sshsig.
// Only SHA-512 and SHA-256 hash algorithms are accepted.
func VerifySignature(data, sig []byte, keys []ssh.PublicKey, namespace string) error {
	parsed, err := sshsig.Unarmor(sig)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSignatureDecode, err)
	}
	if parsed.Namespace != namespace {
		return fmt.Errorf("%w: got %q, want %q", ErrNamespaceMismatch, parsed.Namespace, namespace)
	}
	if parsed.HashAlgorithm != sshsig.HashSHA512 && parsed.HashAlgorithm != sshsig.HashSHA256 {
		return fmt.Errorf("%w: %q", ErrUnsupportedHash, parsed.HashAlgorithm)
	}
	for _, pub := range keys {
		if err := sshsig.Verify(bytes.NewReader(data), parsed, pub, parsed.HashAlgorithm, namespace); err == nil {
			return nil
		}
	}
	return ErrSignatureMismatch
}

// VerifyChecksums verifies sums against its ASCII-armored SSH signature sig in
// pure Go using github.com/hiddeco/sshsig in the "file" namespace against
// signers (allowed-signers lines, defaulting to Signers when empty).
func VerifyChecksums(ctx context.Context, sums, sig []byte, signers string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("verify the release: %w", err)
	}
	if strings.TrimSpace(signers) == "" {
		signers = Signers
	}
	if len(sums) == 0 {
		return errors.New("the release's signature could not be verified: checksums.txt is empty")
	}
	if len(sig) == 0 {
		return errors.New("the release's signature is empty")
	}
	keys, err := parseSigners(signers, "file", true)
	if err != nil {
		return fmt.Errorf("the release's signature could not be verified: %w", err)
	}
	err = VerifySignature(sums, sig, keys, "file")
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ErrNamespaceMismatch):
		return fmt.Errorf("the release's %w", err)
	case errors.Is(err, ErrUnsupportedHash):
		return fmt.Errorf("the release's signature uses %w", err)
	case errors.Is(err, ErrSignatureDecode):
		return fmt.Errorf("the release's signature does not match the release key: %w", err)
	default:
		return errors.New("the release's signature does not match the release key")
	}
}

// ChecksumOf returns the lowercase hex SHA-256 checksum recorded for name in
// sums, or "".
func ChecksumOf(sums []byte, name string) string {
	if name == "" {
		return ""
	}
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name && isHexSHA256(f[0]) {
			return strings.ToLower(f[0])
		}
	}
	return ""
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
