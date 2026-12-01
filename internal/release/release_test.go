package release

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hiddeco/sshsig"
	"golang.org/x/crypto/ssh"
)

// releaseKey matches the key in an allowed-signers line: its type and base64 body.
var releaseKey = regexp.MustCompile(`(?:sk-)?(?:ssh-ed25519|ecdsa-sha2-nistp[0-9]+|ssh-rsa)(?:@openssh\.com)? [A-Za-z0-9+/]+=*`)

func signerKeys(t *testing.T, where, text string) []string {
	t.Helper()
	var keys []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, `release namespaces="file" `) {
			t.Errorf("%s: %q is not a line for the principal release and the namespace file", where, line)
		}
		k := releaseKey.FindString(line)
		if k == "" {
			t.Errorf("%s: %q holds no key", where, line)
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// The keys in the code are the ones in .github/release-signers and in
// install.sh: the same list, in all three, also while a rotation lists two.
func TestSignersMatchTheRepo(t *testing.T) {
	code := signerKeys(t, "Signers", Signers)
	if len(code) == 0 {
		t.Fatal("Signers holds no key")
	}
	b, err := os.ReadFile("../../.github/release-signers")
	if err != nil {
		t.Fatal(err)
	}
	if got := signerKeys(t, ".github/release-signers", string(b)); !slices.Equal(got, code) {
		t.Errorf(".github/release-signers lists %q, the code %q", got, code)
	}
	b, err = os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, block, ok := strings.Cut(string(b), "\nRELEASE_SIGNERS='")
	block, _, closed := strings.Cut(block, "'")
	if !ok || !closed {
		t.Fatal("install.sh has no RELEASE_SIGNERS='...' block")
	}
	if got := signerKeys(t, "install.sh", block); !slices.Equal(got, code) {
		t.Errorf("install.sh lists %q, the code %q", got, code)
	}
}

func makeTestKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	return signer, `release namespaces="file" ` + pub
}

func signPayload(t *testing.T, signer ssh.Signer, data []byte, namespace string) []byte {
	t.Helper()
	sig, err := sshsig.Sign(bytes.NewReader(data), signer, sshsig.HashSHA512, namespace)
	if err != nil {
		t.Fatal(err)
	}
	return sshsig.Armor(sig)
}

func TestVerifyChecksumsPureGoAndCancellation(t *testing.T) {
	k1, line1 := makeTestKey(t)
	k2, line2 := makeTestKey(t)
	other, _ := makeTestKey(t)

	sums := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  helpers_1.0.0.tar.gz\n")
	sig1 := signPayload(t, k1, sums, "file")
	sig2 := signPayload(t, k2, sums, "file")
	sigOther := signPayload(t, other, sums, "file")
	sigWrongNS := signPayload(t, k1, sums, "other-ns")

	// Cancelled context returns context.Canceled, never a signature mismatch.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := VerifyChecksums(cctx, sums, sig1, line1); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled VerifyChecksums = %v, want context.Canceled", err)
	}

	// Single signer and key rotation both succeed.
	if err := VerifyChecksums(context.Background(), sums, sig1, line1); err != nil {
		t.Fatalf("VerifyChecksums(k1): %v", err)
	}
	rotated := line1 + "\n" + line2
	if err := VerifyChecksums(context.Background(), sums, sig2, rotated); err != nil {
		t.Fatalf("VerifyChecksums(k2 rotated): %v", err)
	}

	// Tampered payload, untrusted key, wrong signature namespace, and wrong signer namespace all fail.
	if err := VerifyChecksums(context.Background(), append(sums, 'x'), sig1, line1); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("tampered VerifyChecksums = %v, want signature error", err)
	}
	if err := VerifyChecksums(context.Background(), sums, sigOther, rotated); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("untrusted VerifyChecksums = %v, want signature error", err)
	}
	if err := VerifyChecksums(context.Background(), sums, sigWrongNS, line1); err == nil || !strings.Contains(err.Error(), "namespace") {
		t.Fatalf("wrong-namespace VerifyChecksums = %v, want namespace error", err)
	}
	wrongOptLine := strings.Replace(line1, `namespaces="file"`, `namespaces="other"`, 1)
	if err := VerifyChecksums(context.Background(), sums, sig1, wrongOptLine); err == nil {
		t.Fatal("VerifyChecksums accepted signer restricted to namespaces=\"other\"")
	}
}

func TestVerifyChecksumsInteropsWithSSHKeygen(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "rel")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v: %s", err, out)
	}
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(pub))
	line := `release namespaces="file" ` + f[0] + " " + f[1]

	sums := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  helpers_1.0.0.tar.gz\n")
	sumsPath := filepath.Join(dir, "checksums.txt")
	if err := os.WriteFile(sumsPath, sums, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-Y", "sign", "-n", "file", "-f", keyPath, sumsPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen sign: %v: %s", err, out)
	}
	sig, err := os.ReadFile(sumsPath + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChecksums(context.Background(), sums, sig, line); err != nil {
		t.Fatalf("VerifyChecksums failed on ssh-keygen signature: %v", err)
	}
}

func TestChecksumOfAndParseSigners(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	sums := []byte(strings.ToUpper(sha) + "  *archive.tar.gz\nbad  other.tar.gz\n")
	if got := ChecksumOf(sums, "archive.tar.gz"); got != sha {
		t.Fatalf("ChecksumOf = %q, want %q", got, sha)
	}
	if got := ChecksumOf(sums, "other.tar.gz"); got != "" {
		t.Fatalf("ChecksumOf(invalid hex) = %q, want empty", got)
	}
	keys, err := ParseSigners(Signers)
	if err != nil || len(keys) == 0 {
		t.Fatalf("ParseSigners(Signers) = (%d, %v)", len(keys), err)
	}
}
