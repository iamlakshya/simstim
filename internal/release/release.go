// Package release holds the trusted SSH release signing keys and pure-Go
// verification helpers for release checksums and signatures.
package release

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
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

// ParseSigners extracts the trusted SSH public keys from an allowed-signers
// text block such as .github/release-signers or Signers.
//
// Lines must name the "release" principal. Optional namespaces=... options are
// ignored here so callers verifying envelopes in a dedicated namespace (such as
// the slot launcher) bind directly to their explicit namespace parameter.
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
			return nil, fmt.Errorf("release: malformed signer line %q. Try: use \"release <key-type> <base64-key>\" in allowed-signers", line)
		}
		idx := 1
		allowed := true
		if opt, ok := strings.CutPrefix(fields[idx], "namespaces="); ok {
			idx++
			if enforceNamespace {
				allowed = namespaceAllowed(opt, namespace)
			}
		}
		if idx+1 >= len(fields) {
			return nil, fmt.Errorf("release: signer line missing public key: %q. Try: check the allowed-signers file format", line)
		}
		keyLine := strings.Join(fields[idx:], " ")
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keyLine))
		if err != nil {
			return nil, fmt.Errorf("release: parse signer key: %w. Try: check the SSH public key in allowed-signers", err)
		}
		if allowed {
			keys = append(keys, pub)
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("release: no matching release signer keys configured. Try: pass an allowed-signers file with at least one release key")
	}
	return keys, nil
}

func namespaceAllowed(rawOpt, want string) bool {
	trimmed := strings.Trim(rawOpt, `"`)
	if trimmed == "" {
		return false
	}
	parts := strings.Split(trimmed, ",")
	return slices.Contains(parts, want) || slices.Contains(parts, "*")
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
	parsed, err := sshsig.Unarmor(sig)
	if err != nil {
		return fmt.Errorf("the release's signature does not match the release key: %w", err)
	}
	if parsed.Namespace != "file" {
		return fmt.Errorf("the release's signature namespace %q does not match \"file\"", parsed.Namespace)
	}
	if parsed.HashAlgorithm != sshsig.HashSHA512 && parsed.HashAlgorithm != sshsig.HashSHA256 {
		return fmt.Errorf("the release's signature uses unsupported hash algorithm %q", parsed.HashAlgorithm)
	}
	for _, pub := range keys {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("verify the release: %w", err)
		}
		if err := sshsig.Verify(bytes.NewReader(sums), parsed, pub, parsed.HashAlgorithm, "file"); err == nil {
			return nil
		}
	}
	return errors.New("the release's signature does not match the release key")
}

// ChecksumOf returns the lowercase hex SHA-256 checksum recorded for name in
// sums, or "".
func ChecksumOf(sums []byte, name string) string {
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
