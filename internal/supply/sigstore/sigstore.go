// Package sigstore verifies OCI 1.1 Sigstore bundles and legacy cosign
// simple-signing signatures offline against the embedded or user-supplied
// Sigstore trusted root (isolation spec 20.8).
package sigstore

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/iamlakshya/simstim/internal/supply/launch"
)

//go:embed trusted_root.json
var embeddedTrustedRootJSON string

var (
	embeddedRootOnce sync.Once
	embeddedRootSum  [32]byte
	errEmbeddedRoot  error
)

func embeddedTrustedRootDigest() ([32]byte, error) {
	embeddedRootOnce.Do(func() {
		raw := []byte(embeddedTrustedRootJSON)
		if _, err := root.NewTrustedRootFromJSON(raw); err != nil {
			errEmbeddedRoot = fmt.Errorf("parse embedded trusted_root.json: %w", err)
			return
		}
		embeddedRootSum = sha256.Sum256(raw)
	})
	return embeddedRootSum, errEmbeddedRoot
}

// Media types and size caps for offline Sigstore image verification (spec 20.8).
const (
	SigstoreBundleMediaTypeV03    = "application/vnd.dev.sigstore.bundle.v0.3+json"
	SigstoreBundleMediaTypePrefix = "application/vnd.dev.sigstore.bundle"
	SimpleSigningMediaType        = "application/vnd.dev.cosign.simplesigning.v1+json"
	CosignSignPredicateType       = "https://sigstore.dev/cosign/sign/v1"
	BundlePredicateAnnotation     = "dev.sigstore.bundle.predicateType"

	MaxTrustedRootBytes     = 1 << 20 // 1 MiB cap on custom trusted_root.json
	MaxSignatureBundleBytes = 4 << 20 // 4 MiB cap on fetched signature bundles
)

// ImagePolicy configures offline Sigstore verification for OCI session images
// ([sandbox.image_policy], spec 20.8).
type ImagePolicy struct {
	Identity    string
	Issuer      string
	TrustedRoot string
}

// Enabled reports whether signature verification is turned on.
func (p ImagePolicy) Enabled() bool {
	return strings.TrimSpace(p.Identity) != "" && strings.TrimSpace(p.Issuer) != ""
}

// Validate checks that identity, issuer and trusted_root are well-formed.
func (p ImagePolicy) Validate() error {
	if err := p.validateFields(); err != nil {
		return err
	}
	if trPath := strings.TrimSpace(p.TrustedRoot); trPath != "" {
		if _, _, err := LoadTrustedRoot(trPath); err != nil {
			return err
		}
	}
	return nil
}

func (p ImagePolicy) validateFields() error {
	id := strings.TrimSpace(p.Identity)
	iss := strings.TrimSpace(p.Issuer)

	if id == "" && iss == "" {
		return nil
	}
	if id == "" {
		return errors.New("sandbox.image_policy.issuer requires sandbox.image_policy.identity")
	}
	if iss == "" {
		return errors.New("sandbox.image_policy.identity requires sandbox.image_policy.issuer")
	}
	if strings.ContainsAny(id, "\x00\r\n") {
		return errors.New("sandbox.image_policy.identity must not contain control characters")
	}
	return validateIssuerURL(iss)
}

// Hash returns a stable SHA-256 digest of the effective image policy, including
// the bytes of the trusted root (embedded or custom), so any change to identity,
// issuer or trusted root invalidates cached policy records in images.lock.
func (p ImagePolicy) Hash() (string, error) {
	if !p.Enabled() {
		return "", nil
	}
	var (
		rootSum [32]byte
		err     error
	)
	if strings.TrimSpace(p.TrustedRoot) == "" {
		rootSum, err = embeddedTrustedRootDigest()
		if err != nil {
			return "", err
		}
	} else {
		_, rawRoot, lerr := LoadTrustedRoot(p.TrustedRoot)
		if lerr != nil {
			return "", lerr
		}
		rootSum = sha256.Sum256(rawRoot)
	}
	h := sha256.New()
	fmt.Fprintf(h, "image-policy-v1\n%s\n%s\n%x\n",
		strings.TrimSpace(p.Identity),
		strings.TrimSpace(p.Issuer),
		rootSum,
	)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// LoadTrustedRoot loads the Sigstore trusted root from path, or uses the
// embedded public-good trusted_root.json when path is empty.
func LoadTrustedRoot(path string) (*root.TrustedRoot, []byte, error) {
	p := strings.TrimSpace(path)
	var raw []byte
	if p != "" {
		var err error
		raw, err = readTrustedRootFile(p)
		if err != nil {
			return nil, nil, err
		}
	} else {
		raw = []byte(embeddedTrustedRootJSON)
	}
	tr, err := root.NewTrustedRootFromJSON(raw)
	if err != nil {
		if p != "" {
			return nil, nil, fmt.Errorf("parse trusted_root %q: %w", p, err)
		}
		return nil, nil, fmt.Errorf("parse embedded trusted_root.json: %w", err)
	}
	return tr, raw, nil
}

func readTrustedRootFile(path string) ([]byte, error) {
	f, err := openRegularNonBlock(path)
	if err != nil {
		return nil, fmt.Errorf("open trusted_root %q: %w", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat trusted_root %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("trusted_root %q must be a regular file", path)
	}
	if err := clearNonBlock(f); err != nil {
		return nil, fmt.Errorf("configure trusted_root %q: %w", path, err)
	}
	if fi.Size() > MaxTrustedRootBytes {
		return nil, fmt.Errorf("trusted_root %q exceeds %d bytes", path, MaxTrustedRootBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxTrustedRootBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read trusted_root %q: %w", path, err)
	}
	if int64(len(raw)) > MaxTrustedRootBytes {
		return nil, fmt.Errorf("trusted_root %q exceeds %d bytes", path, MaxTrustedRootBytes)
	}
	return raw, nil
}

func validateIssuerURL(raw string) error {
	if strings.ContainsAny(raw, "\x00\r\n \t") {
		return errors.New("sandbox.image_policy.issuer must not contain whitespace or control characters")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("sandbox.image_policy.issuer must be an https:// URL, not %q", raw)
	}
	return nil
}

// SigErrorKind categorizes an offline Sigstore verification failure so callers
// can present the exact spec 20.8 error message and Try hint.
type SigErrorKind int

const (
	// SigErrInvalid marks a malformed bundle, bad signature or mismatched payload.
	SigErrInvalid SigErrorKind = iota + 1
	// SigErrMissing marks an image with no signature attached.
	SigErrMissing
	// SigErrIdentity marks a valid signature whose certificate SAN or issuer differs from policy.
	SigErrIdentity
	// SigErrUntrustedKey marks a signature using a Fulcio CA, Rekor log or TSA not in trusted_root.
	SigErrUntrustedKey
)

// ImageSignatureError describes why an image signature failed policy verification.
type ImageSignatureError struct {
	Kind           SigErrorKind
	ActualIdentity string
	ActualIssuer   string
	WantIdentity   string
	WantIssuer     string
	Detail         string
	Err            error
}

func (e *ImageSignatureError) Error() string {
	switch e.Kind {
	case SigErrMissing:
		return "image has no signature"
	case SigErrIdentity:
		if e.ActualIdentity != "" && e.ActualIdentity != e.WantIdentity {
			return fmt.Sprintf("signed by %s, policy wants %s", e.ActualIdentity, e.WantIdentity)
		}
		if e.ActualIssuer != "" && e.ActualIssuer != e.WantIssuer {
			return fmt.Sprintf("signed with issuer %s, policy wants %s", e.ActualIssuer, e.WantIssuer)
		}
		return fmt.Sprintf("certificate identity does not match %s (%s)", e.WantIdentity, e.WantIssuer)
	case SigErrUntrustedKey:
		return "signature uses a Sigstore key not in trusted_root"
	default:
		if e.Detail != "" {
			return e.Detail
		}
		if e.Err != nil {
			return e.Err.Error()
		}
		return "signature verification failed"
	}
}

// Unwrap returns the underlying verification error.
func (e *ImageSignatureError) Unwrap() error { return e.Err }

// VerifiedSignature describes an accepted signature.
type VerifiedSignature struct {
	Identity     string
	Issuer       string
	TargetDigest string
}

// VerifySigstoreBundle verifies an OCI 1.1 Sigstore bundle offline against
// policy for targetDigest ("sha256:<64 lowercase hex>").
func VerifySigstoreBundle(policy ImagePolicy, bundleJSON []byte, targetDigest string) (VerifiedSignature, error) {
	digestBytes, err := parseSHA256Bytes(targetDigest)
	if err != nil {
		return VerifiedSignature{}, &ImageSignatureError{Kind: SigErrInvalid, Detail: err.Error(), Err: err}
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return VerifiedSignature{}, &ImageSignatureError{
			Kind:   SigErrInvalid,
			Detail: "could not decode Sigstore bundle",
			Err:    err,
		}
	}
	res, err := verifyBundleOffline(policy, &b, verify.WithArtifactDigest("sha256", digestBytes))
	if err != nil {
		return VerifiedSignature{}, err
	}
	if res.Statement != nil && res.Statement.PredicateType != CosignSignPredicateType {
		return VerifiedSignature{}, &ImageSignatureError{
			Kind:   SigErrInvalid,
			Detail: fmt.Sprintf("bundle predicate type %q is not an image signature", res.Statement.PredicateType),
		}
	}
	return verifiedFromResult(res, targetDigest), nil
}

// VerifyLegacyCosignSignature verifies a legacy sha256-<hex>.sig simple-signing
// layer offline against policy for targetDigest ("sha256:<64 lowercase hex>").
func VerifyLegacyCosignSignature(policy ImagePolicy, sig LegacyCosignSignature, targetDigest string) (VerifiedSignature, error) {
	if _, err := parseSHA256Bytes(targetDigest); err != nil {
		return VerifiedSignature{}, &ImageSignatureError{Kind: SigErrInvalid, Detail: err.Error(), Err: err}
	}
	if err := checkSimpleSigningPayload(sig.Payload, sig.PayloadDigestHex, targetDigest); err != nil {
		return VerifiedSignature{}, err
	}
	b, err := buildLegacyBundle(sig)
	if err != nil {
		return VerifiedSignature{}, &ImageSignatureError{Kind: SigErrInvalid, Detail: err.Error(), Err: err}
	}
	res, err := verifyBundleOffline(policy, b, verify.WithArtifact(bytes.NewReader(sig.Payload)))
	if err != nil {
		return VerifiedSignature{}, err
	}
	return verifiedFromResult(res, targetDigest), nil
}

func verifyBundleOffline(policy ImagePolicy, b *bundle.Bundle, artifactOpt verify.ArtifactPolicyOption) (*verify.VerificationResult, error) {
	if err := policy.validateFields(); err != nil {
		return nil, &ImageSignatureError{Kind: SigErrInvalid, Detail: err.Error(), Err: err}
	}
	if !policy.Enabled() {
		return nil, &ImageSignatureError{Kind: SigErrInvalid, Detail: "image policy has no identity or issuer"}
	}
	tr, _, err := LoadTrustedRoot(policy.TrustedRoot)
	if err != nil {
		return nil, &ImageSignatureError{Kind: SigErrInvalid, Detail: err.Error(), Err: err}
	}
	sev, err := verify.NewVerifier(
		tr,
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1),
		verify.WithoutStatementPredicate(),
	)
	if err != nil {
		return nil, &ImageSignatureError{Kind: SigErrInvalid, Detail: "could not create verifier", Err: err}
	}
	id := strings.TrimSpace(policy.Identity)
	iss := strings.TrimSpace(policy.Issuer)
	certID, err := verify.NewShortCertificateIdentity(iss, "", id, "")
	if err != nil {
		return nil, &ImageSignatureError{Kind: SigErrInvalid, Detail: err.Error(), Err: err}
	}
	res, err := sev.Verify(b, verify.NewPolicy(artifactOpt, verify.WithCertificateIdentity(certID)))
	if err != nil {
		return nil, classifyVerifyError(err, b, tr, id, iss)
	}
	return res, nil
}

func verifiedFromResult(res *verify.VerificationResult, targetDigest string) VerifiedSignature {
	var id, iss string
	if res != nil && res.Signature != nil && res.Signature.Certificate != nil {
		id = res.Signature.Certificate.SubjectAlternativeName
		iss = res.Signature.Certificate.Issuer
	}
	return VerifiedSignature{
		Identity:     id,
		Issuer:       iss,
		TargetDigest: targetDigest,
	}
}

func classifyVerifyError(err error, b *bundle.Bundle, tr *root.TrustedRoot, wantID, wantIssuer string) *ImageSignatureError {
	var noMatch *verify.ErrNoMatchingCertificateIdentity
	if errors.As(err, &noMatch) {
		actualID, actualIssuer := extractBundleCertIdentity(b)
		return &ImageSignatureError{
			Kind:           SigErrIdentity,
			ActualIdentity: actualID,
			ActualIssuer:   actualIssuer,
			WantIdentity:   wantID,
			WantIssuer:     wantIssuer,
			Err:            err,
		}
	}
	if isUntrustedRootError(err, b, tr) {
		return &ImageSignatureError{
			Kind:         SigErrUntrustedKey,
			WantIdentity: wantID,
			WantIssuer:   wantIssuer,
			Err:          err,
		}
	}
	return &ImageSignatureError{
		Kind:         SigErrInvalid,
		WantIdentity: wantID,
		WantIssuer:   wantIssuer,
		Detail:       err.Error(),
		Err:          err,
	}
}

func extractBundleCertIdentity(b *bundle.Bundle) (identity, issuer string) {
	if b == nil {
		return "", ""
	}
	vc, err := b.VerificationContent()
	if err != nil || vc == nil {
		return "", ""
	}
	leaf := vc.Certificate()
	if leaf == nil {
		return "", ""
	}
	summary, err := certificate.SummarizeCertificate(leaf)
	if err != nil {
		return "", ""
	}
	return summary.SubjectAlternativeName, summary.Issuer
}

func isUntrustedRootError(err error, b *bundle.Bundle, tr *root.TrustedRoot) bool {
	var unknownAuth x509.UnknownAuthorityError
	if errors.As(err, &unknownAuth) {
		return true
	}
	msg := err.Error()
	if strings.Contains(msg, "failed to verify leaf certificate") ||
		strings.Contains(msg, "certificate signed by unknown authority") {
		return true
	}
	if b == nil || tr == nil {
		return false
	}
	if strings.Contains(msg, "failed to verify log inclusion") || strings.Contains(msg, "failed to verify timestamps") {
		entries, terr := b.TlogEntries()
		if terr == nil && len(entries) > 0 {
			rekorLogs := tr.RekorLogs()
			known := 0
			for _, e := range entries {
				hexKey := hex.EncodeToString([]byte(e.LogKeyID()))
				if _, ok := rekorLogs[hexKey]; ok {
					known++
				}
			}
			if known == 0 {
				return true
			}
		}
	}
	return false
}

func parseSHA256Bytes(digest string) ([]byte, error) {
	hexPart, ok := strings.CutPrefix(strings.TrimSpace(digest), "sha256:")
	if !ok || !launch.IsLowerSHA256Hex(hexPart) {
		return nil, fmt.Errorf("invalid sha256 digest %q", digest)
	}
	b, err := hex.DecodeString(hexPart)
	if err != nil {
		return nil, fmt.Errorf("invalid sha256 digest %q: %w", digest, err)
	}
	return b, nil
}
