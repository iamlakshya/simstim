package sigstore_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/supply/sigstore"
	"github.com/iamlakshya/simstim/internal/supply/sigstoretest"
)

func TestEmbeddedTrustedRootLoads(t *testing.T) {
	tr, raw, err := sigstore.LoadTrustedRoot("")
	if err != nil {
		t.Fatalf("LoadTrustedRoot(embedded): %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("embedded trusted_root.json is empty")
	}
	if len(tr.FulcioCertificateAuthorities()) == 0 {
		t.Fatal("embedded trusted_root.json has no Fulcio CAs")
	}
	if len(tr.RekorLogs()) == 0 {
		t.Fatal("embedded trusted_root.json has no Rekor logs")
	}
	if len(tr.TimestampingAuthorities()) == 0 {
		t.Fatal("embedded trusted_root.json has no timestamp authorities")
	}
}

func TestImagePolicyValidateAndHash(t *testing.T) {
	auth := sigstoretest.NewAuthority(t)

	// Disabled policy is valid and produces an empty hash.
	var empty sigstore.ImagePolicy
	if empty.Enabled() {
		t.Fatal("empty policy should be disabled")
	}
	if err := empty.Validate(); err != nil {
		t.Fatalf("empty Validate: %v", err)
	}
	if h, err := empty.Hash(); err != nil || h != "" {
		t.Fatalf("empty Hash = (%q, %v), want empty", h, err)
	}

	// Missing issuer or identity, non-https issuer, and bad trusted_root fail.
	badCases := []sigstore.ImagePolicy{
		{Identity: "release@example.com"},
		{Issuer: "https://accounts.google.com"},
		{Identity: "release@example.com", Issuer: "http://accounts.google.com"},
		{Identity: "release@example.com", Issuer: "https://accounts.google.com", TrustedRoot: filepath.Join(t.TempDir(), "missing.json")},
	}
	for i, tc := range badCases {
		if err := tc.Validate(); err == nil {
			t.Errorf("case %d (%+v): expected Validate error, got nil", i, tc)
		}
	}

	// Policy hash changes when identity, issuer, or trusted_root content changes.
	p1 := sigstore.ImagePolicy{
		Identity:    "release@example.com",
		Issuer:      "https://accounts.google.com",
		TrustedRoot: auth.TrustedRootPath,
	}
	h1, err := p1.Hash()
	if err != nil || !strings.HasPrefix(h1, "sha256:") {
		t.Fatalf("p1.Hash = (%q, %v)", h1, err)
	}
	p2 := p1
	p2.Identity = "ci@example.com"
	h2, err := p2.Hash()
	if err != nil || h2 == h1 {
		t.Fatalf("identity change did not change policy hash: %q vs %q (err=%v)", h1, h2, err)
	}
	p3 := p1
	p3.TrustedRoot = "" // embedded root instead of custom file
	h3, err := p3.Hash()
	if err != nil || h3 == h1 {
		t.Fatalf("trusted_root change did not change policy hash: %q vs %q (err=%v)", h1, h3, err)
	}

	// Corrupt custom trusted_root fails.
	badRoot := filepath.Join(t.TempDir(), "bad-root.json")
	if err := os.WriteFile(badRoot, []byte(`{"not":"a root"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pBad := p1
	pBad.TrustedRoot = badRoot
	if err := pBad.Validate(); err == nil {
		t.Fatal("expected error for corrupt trusted_root.json")
	}
}

func TestVerifySigstoreBundleAndLegacyOffline(t *testing.T) {
	auth := sigstoretest.NewAuthority(t)
	otherAuth := sigstoretest.NewAuthority(t)

	digestA := "sha256:" + strings.Repeat("a", 64)
	digestB := "sha256:" + strings.Repeat("b", 64)
	wantID := "release@example.com"
	wantIssuer := "https://accounts.google.com"

	pol := sigstore.ImagePolicy{
		Identity:    wantID,
		Issuer:      wantIssuer,
		TrustedRoot: auth.TrustedRootPath,
	}

	// 1. Valid cosign v3 OCI 1.1 DSSE bundle (Rekor v1 inclusion proof + TSA).
	bundleV3 := auth.SignBundleV03(t, wantID, wantIssuer, digestA)
	vs, err := sigstore.VerifySigstoreBundle(pol, bundleV3, digestA)
	if err != nil {
		t.Fatalf("VerifySigstoreBundle(v3): %v", err)
	}
	if vs.Identity != wantID || vs.Issuer != wantIssuer || vs.TargetDigest != digestA {
		t.Fatalf("unexpected VerifiedSignature: %+v", vs)
	}

	// 2. Valid cosign v3 DSSE bundle backed by Rekor v2 + TSA.
	bundleRekorV2 := auth.SignBundleV03RekorV2(t, wantID, wantIssuer, digestA)
	if _, err := sigstore.VerifySigstoreBundle(pol, bundleRekorV2, digestA); err != nil {
		t.Fatalf("VerifySigstoreBundle(rekor v2): %v", err)
	}

	// 3. Valid legacy cosign .sig simple-signing signature.
	legacy := auth.SignLegacy(t, wantID, wantIssuer, "ghcr.io/acme/dev", digestA)
	vsLegacy, err := sigstore.VerifyLegacyCosignSignature(pol, legacy, digestA)
	if err != nil {
		t.Fatalf("VerifyLegacyCosignSignature: %v", err)
	}
	if vsLegacy.Identity != wantID || vsLegacy.Issuer != wantIssuer {
		t.Fatalf("unexpected legacy VerifiedSignature: %+v", vsLegacy)
	}

	// 4. Wrong identity reports SigErrIdentity with actual identity.
	wrongIDBundle := auth.SignBundleV03(t, "ci@example.com", wantIssuer, digestA)
	_, err = sigstore.VerifySigstoreBundle(pol, wrongIDBundle, digestA)
	var se *sigstore.ImageSignatureError
	if !errors.As(err, &se) || se.Kind != sigstore.SigErrIdentity || se.ActualIdentity != "ci@example.com" {
		t.Fatalf("wrong identity err = %v (%+v), want SigErrIdentity ci@example.com", err, se)
	}

	// 5. Wrong issuer reports SigErrIdentity with actual issuer.
	wrongIssuerBundle := auth.SignBundleV03(t, wantID, "https://token.actions.githubusercontent.com", digestA)
	_, err = sigstore.VerifySigstoreBundle(pol, wrongIssuerBundle, digestA)
	if !errors.As(err, &se) || se.Kind != sigstore.SigErrIdentity || se.ActualIssuer != "https://token.actions.githubusercontent.com" {
		t.Fatalf("wrong issuer err = %v (%+v), want SigErrIdentity wrong issuer", err, se)
	}

	// 6. Unknown Sigstore key (different trusted_root) reports SigErrUntrustedKey.
	unknownKeyBundle := otherAuth.SignBundleV03(t, wantID, wantIssuer, digestA)
	_, err = sigstore.VerifySigstoreBundle(pol, unknownKeyBundle, digestA)
	if !errors.As(err, &se) || se.Kind != sigstore.SigErrUntrustedKey {
		t.Fatalf("unknown key err = %v (%+v), want SigErrUntrustedKey", err, se)
	}
	// Also against embedded public-good root:
	polEmbedded := sigstore.ImagePolicy{Identity: wantID, Issuer: wantIssuer}
	_, err = sigstore.VerifySigstoreBundle(polEmbedded, bundleV3, digestA)
	if !errors.As(err, &se) || se.Kind != sigstore.SigErrUntrustedKey {
		t.Fatalf("embedded root vs test CA err = %v (%+v), want SigErrUntrustedKey", err, se)
	}

	// 7. Digest mismatch fails for both v3 bundle and legacy .sig.
	if _, err := sigstore.VerifySigstoreBundle(pol, bundleV3, digestB); err == nil {
		t.Fatal("expected error verifying bundle signed for digestA against digestB")
	}
	if _, err := sigstore.VerifyLegacyCosignSignature(pol, legacy, digestB); err == nil {
		t.Fatal("expected error verifying legacy sig signed for digestA against digestB")
	}

	// 8. Non-signature attestation predicate (e.g. SPDX) and empty predicateType are rejected.
	sbomBundle := auth.SignBundleWithPredicate(t, wantID, wantIssuer, digestA, "https://spdx.dev/Document")
	if _, err := sigstore.VerifySigstoreBundle(pol, sbomBundle, digestA); err == nil {
		t.Fatal("expected non-signature predicate bundle to be rejected")
	}
	emptyPredBundle := auth.SignBundleWithPredicate(t, wantID, wantIssuer, digestA, "")
	if _, err := sigstore.VerifySigstoreBundle(pol, emptyPredBundle, digestA); err == nil {
		t.Fatal("expected empty predicateType DSSE bundle to be rejected")
	}

	// 9. Legacy cosign signature with empty SignatureB64 returns a clean error (no %!w(<nil>)).
	emptySig := legacy
	emptySig.SignatureB64 = ""
	if _, err := sigstore.VerifyLegacyCosignSignature(pol, emptySig, digestA); err == nil {
		t.Fatal("expected empty legacy signature to be rejected")
	} else if strings.Contains(err.Error(), "%!w") || strings.Contains(err.Error(), "<nil>") {
		t.Fatalf("empty legacy signature error has malformed formatting: %q", err.Error())
	}

	// 10. Legacy cosign signature with a non-CERTIFICATE leaf PEM block is rejected.
	badPEM := legacy
	badPEM.CertPEM = strings.Replace(legacy.CertPEM, "BEGIN CERTIFICATE", "BEGIN PUBLIC KEY", 1)
	badPEM.CertPEM = strings.Replace(badPEM.CertPEM, "END CERTIFICATE", "END PUBLIC KEY", 1)
	if _, err := sigstore.VerifyLegacyCosignSignature(pol, badPEM, digestA); err == nil || !strings.Contains(err.Error(), "PEM certificate") {
		t.Fatalf("non-CERTIFICATE leaf PEM err = %v, want PEM certificate error", err)
	}
}

func TestLoadTrustedRootReturnsOwnedCopy(t *testing.T) {
	pol := sigstore.ImagePolicy{
		Identity: "https://github.com/acme/repo/.github/workflows/release.yml@refs/heads/main",
		Issuer:   "https://token.actions.githubusercontent.com",
	}
	hashBefore, err := pol.Hash()
	if err != nil {
		t.Fatalf("Hash before mutation: %v", err)
	}
	_, raw1, err := sigstore.LoadTrustedRoot("")
	if err != nil {
		t.Fatalf("first LoadTrustedRoot: %v", err)
	}
	if len(raw1) == 0 {
		t.Fatal("LoadTrustedRoot returned empty bytes")
	}
	raw1[0] = 'X'

	_, raw2, err := sigstore.LoadTrustedRoot("")
	if err != nil {
		t.Fatalf("second LoadTrustedRoot after mutating first slice: %v", err)
	}
	if raw2[0] == 'X' {
		t.Fatal("mutation of first LoadTrustedRoot slice leaked into embedded trusted root")
	}
	hashAfter, err := pol.Hash()
	if err != nil || hashAfter != hashBefore {
		t.Fatalf("Hash after mutation = (%q, %v), want %q", hashAfter, err, hashBefore)
	}
}
