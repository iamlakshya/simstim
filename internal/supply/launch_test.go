package supply_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hiddeco/sshsig"
	"golang.org/x/crypto/ssh"

	"github.com/iamlakshya/simstim/internal/client/helpers"
	"github.com/iamlakshya/simstim/internal/supply"
)

func testSSHKeyPair(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	authLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	return signer, `release namespaces="file" ` + authLine
}

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.6.0", "0.5.9", 1},
		{"0.6.0", "0.6.0", 0},
		{"0.5.9", "0.6.0", -1},
		{"0.6.0", "0.6.0-rc.1", 1},
		{"0.6.0-rc.2", "0.6.0-rc.10", -1},
		{"0.6.0-beta.1", "0.6.0-alpha.9", 1},
		{"0.1.0", "0.0.0-dev", 1},
		{"0.6.0", "0.6.0+build.1", 0},
		{"0.6.0+20261130.1", "0.6.0-rc.1+build.2", 1},
		{"1.0.0", "0.99.99", 1},
		{"0.6.0-999999999999999999999999999", "0.6.0-999999999999999999999999998", 1},
		{"0.6.0-1000000000000000000000000000", "0.6.0-999999999999999999999999999", 1},
		{"0.6.0-999999999999999999999999999", "0.6.0-999999999999999999999999999", 0},
		{"1.0.0-9223372036854775808.1", "1.0.0-9223372036854775809.0", -1},
		{"1.0.0-18446744073709551616", "1.0.0-18446744073709551617", -1},
		{"1.0.0-99999999999999999999", "1.0.0-100000000000000000000", -1},
		{"1.0.0-100000000000000000000", "1.0.0-99999999999999999999", 1},
	}
	for _, tc := range cases {
		got, err := supply.CompareSemver(tc.a, tc.b)
		if err != nil || got != tc.want {
			t.Errorf("CompareSemver(%q, %q) = (%d, %v), want (%d, nil)", tc.a, tc.b, got, err, tc.want)
		}
	}
	for _, bad := range []string{
		"", "v0.6.0", "0.6", "0.06.0", "0.6.0-", "0.6.0-01", "not-semver",
		"0.6.0+", "0.6.0+bad space", "0.6.0+a..b", "0.6.0+a+b", "0.6.0+bad_char", "0.6.0+.lead", "0.6.0+trail.",
	} {
		if _, err := supply.ParseSemver(bad); err == nil {
			t.Errorf("ParseSemver(%q) succeeded, want error", bad)
		}
	}
}

func TestLaunchEnvelopeBuildDecodeAndVerify(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, supply.LaunchAssetName("amd64"))
	if err := os.WriteFile(bin, []byte("\x7fELFfake-launcher-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	env, raw, err := supply.BuildLaunchEnvelope(bin, "0.6.0", "amd64")
	if err != nil {
		t.Fatalf("BuildLaunchEnvelope: %v", err)
	}
	got, err := supply.DecodeLaunchEnvelope(raw)
	if err != nil {
		t.Fatalf("DecodeLaunchEnvelope: %v", err)
	}
	if got != env {
		t.Fatalf("decoded = %+v, want %+v", got, env)
	}

	signer, signersText := testSSHKeyPair(t)
	sig, err := sshsig.Sign(bytes.NewReader(raw), signer, sshsig.HashSHA512, supply.LaunchNamespace())
	if err != nil {
		t.Fatalf("sshsig.Sign: %v", err)
	}
	sigPEM := sshsig.Armor(sig)

	if err := supply.VerifyLaunchEnvelopeSignature(raw, sigPEM, signersText, supply.LaunchNamespace()); err != nil {
		t.Fatalf("VerifyLaunchEnvelopeSignature: %v", err)
	}

	// Wrong namespace (e.g. "file") must be rejected.
	wrongNS, err := sshsig.Sign(bytes.NewReader(raw), signer, sshsig.HashSHA512, "file")
	if err != nil {
		t.Fatal(err)
	}
	if err := supply.VerifyLaunchEnvelopeSignature(raw, sshsig.Armor(wrongNS), signersText, supply.LaunchNamespace()); err == nil {
		t.Error("signature with namespace 'file' was accepted for launch namespace")
	}

	// Wrong key must be rejected.
	otherSigner, _ := testSSHKeyPair(t)
	otherSig, err := sshsig.Sign(bytes.NewReader(raw), otherSigner, sshsig.HashSHA512, supply.LaunchNamespace())
	if err != nil {
		t.Fatal(err)
	}
	if err := supply.VerifyLaunchEnvelopeSignature(raw, sshsig.Armor(otherSig), signersText, supply.LaunchNamespace()); err == nil {
		t.Error("signature by untrusted key was accepted")
	}

	// Tampered envelope must be rejected.
	tampered := bytes.Replace(raw, []byte("0.6.0"), []byte("0.6.1"), 1)
	if err := supply.VerifyLaunchEnvelopeSignature(tampered, sigPEM, signersText, supply.LaunchNamespace()); err == nil {
		t.Error("tampered envelope was accepted")
	}
}

func TestVerifyLaunchEnvelopeInteroperatesWithOpenSSHKeygen(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "release_key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen keygen: %v\n%s", err, out)
	}
	pubRaw, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(pubRaw))
	signersText := `release namespaces="file" ` + fields[0] + " " + fields[1]

	bin := filepath.Join(dir, supply.LaunchAssetName("arm64"))
	if err := os.WriteFile(bin, []byte("\x7fELFopenssh-interop-test"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, meta, err := supply.BuildLaunchEnvelope(bin, "0.7.0", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	metaPath := filepath.Join(dir, supply.LaunchEnvelopeAssetName("arm64"))
	if err := os.WriteFile(metaPath, meta, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-Y", "sign", "-n", supply.LaunchNamespace(), "-f", keyPath, metaPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y sign: %v\n%s", err, out)
	}
	sigPEM, err := os.ReadFile(metaPath + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	if err := supply.VerifyLaunchEnvelopeSignature(meta, sigPEM, signersText, supply.LaunchNamespace()); err != nil {
		t.Fatalf("Go sshsig failed to verify ssh-keygen -Y sign output: %v", err)
	}
}

func TestParseReleaseSignersParsesEmbeddedSigners(t *testing.T) {
	keys, err := supply.ParseReleaseSigners(helpers.ReleaseSigners)
	if err != nil || len(keys) == 0 {
		t.Fatalf("ParseReleaseSigners(helpers.ReleaseSigners) = (%d keys, %v)", len(keys), err)
	}
}

func TestDecodeLaunchEnvelopeRejectsInvalidInputs(t *testing.T) {
	validSHA := strings.Repeat("a", 64)
	cases := []string{
		``,
		`[]`,
		`{"role":"helper","version":"0.6.0","arch":"amd64","sha256":"` + validSHA + `"}`,
		`{"role":"launch","version":"v0.6.0","arch":"amd64","sha256":"` + validSHA + `"}`,
		`{"role":"launch","version":"0.6.0","arch":"386","sha256":"` + validSHA + `"}`,
		`{"role":"launch","version":"0.6.0","arch":"amd64","sha256":"` + strings.Repeat("A", 64) + `"}`,
		`{"role":"launch","version":"0.6.0","arch":"amd64","sha256":"` + validSHA + `","extra":1}`,
		`{"role":"launch","role":"launch","version":"0.6.0","arch":"amd64","sha256":"` + validSHA + `"}`,
		`{"role":"helper","Role":"launch","version":"0.6.0","arch":"amd64","sha256":"` + validSHA + `"}`,
		`{"Role":"launch","version":"0.6.0","arch":"amd64","sha256":"` + validSHA + `"}`,
		`{"role":"launch","Version":"0.6.0","arch":"amd64","sha256":"` + validSHA + `"}`,
		`{"role":"launch","version":"0.6.0","arch":"amd64","\u017fha256":"` + validSHA + `"}`,
		`{"role":"launch","version":"0.6.0","arch":"amd64","sha256":"` + validSHA + `"} {}`,
	}
	for _, raw := range cases {
		_, err := supply.DecodeLaunchEnvelope([]byte(raw))
		if err == nil {
			t.Errorf("DecodeLaunchEnvelope(%q) succeeded, want error", raw)
			continue
		}
		if strings.Count(err.Error(), "Try:") != 1 {
			t.Errorf("DecodeLaunchEnvelope(%q) err = %q, want exactly one Try: hint", raw, err.Error())
		}
	}
}

func TestLaunchVerificationErrorsCarrySingleTryHint(t *testing.T) {
	signer, signersText := testSSHKeyPair(t)
	meta := []byte(`{"role":"launch","version":"0.6.0","arch":"amd64","sha256":"` + strings.Repeat("a", 64) + `"}` + "\n")
	wrongNS, err := sshsig.Sign(bytes.NewReader(meta), signer, sshsig.HashSHA512, "file")
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, _ := testSSHKeyPair(t)
	otherSig, err := sshsig.Sign(bytes.NewReader(meta), otherSigner, sshsig.HashSHA512, supply.LaunchNamespace())
	if err != nil {
		t.Fatal(err)
	}

	checks := []struct {
		name string
		err  error
	}{
		{"empty envelope", supply.VerifyLaunchEnvelopeSignature(nil, []byte("sig"), signersText, supply.LaunchNamespace())},
		{"empty signature", supply.VerifyLaunchEnvelopeSignature(meta, nil, signersText, supply.LaunchNamespace())},
		{"empty namespace", supply.VerifyLaunchEnvelopeSignature(meta, []byte("sig"), signersText, "")},
		{"malformed sshsig", supply.VerifyLaunchEnvelopeSignature(meta, []byte("not-a-sig"), signersText, supply.LaunchNamespace())},
		{"wrong namespace", supply.VerifyLaunchEnvelopeSignature(meta, sshsig.Armor(wrongNS), signersText, supply.LaunchNamespace())},
		{"untrusted key", supply.VerifyLaunchEnvelopeSignature(meta, sshsig.Armor(otherSig), signersText, supply.LaunchNamespace())},
		{"empty signers", supply.VerifyLaunchEnvelopeSignature(meta, sshsig.Armor(otherSig), "", supply.LaunchNamespace())},
		{"malformed signer line", func() error { _, e := supply.ParseReleaseSigners("bad line"); return e }()},
		{"invalid semver", func() error { _, e := supply.ParseSemver("v1.0.0"); return e }()},
	}
	for _, tc := range checks {
		if tc.err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
			continue
		}
		if strings.Count(tc.err.Error(), "Try:") != 1 {
			t.Errorf("%s: err = %q, want exactly one Try: hint", tc.name, tc.err.Error())
		}
	}
}
