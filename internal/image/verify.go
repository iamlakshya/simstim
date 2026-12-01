package image

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply/sigstore"
)

// VerifyImageSignature fetches and verifies cosign signatures for refStr@digest
// (and, for multi-arch indexes, the linux/<arch> platform manifest when the
// index itself is unsigned) against policy. On success it returns the
// LockSignature to record in images.lock.
func VerifyImageSignature(
	ctx context.Context,
	refStr, digest, arch string,
	platforms map[string]string,
	policy sigstore.ImagePolicy,
	opts PullOptions,
) (LockSignature, error) {
	policyHash, err := policy.Hash()
	if err != nil {
		return LockSignature{}, &Error{
			Code:    CodeSignature,
			Message: err.Error(),
			Hint:    "Check `[sandbox.image_policy]` in config.toml.",
			Err:     err,
		}
	}
	// 1. Check signatures attached directly to the pinned index or manifest digest.
	vs, bestErr, err := verifyOneDigest(ctx, refStr, digest, policy, opts)
	if err != nil {
		return LockSignature{}, err
	}
	if vs != nil {
		return LockSignature{
			SignedBy: vs.Identity,
			Policy:   policyHash,
		}, nil
	}

	// 2. For a multi-arch index, check a platform-only signature for linux/<arch>.
	platDigest := ""
	if arch != "" {
		if platforms != nil {
			platDigest = platforms[arch]
		}
		if platDigest == "" {
			if isIdx, resolvedPlats, rerr := ResolveDigestPlatforms(ctx, refStr, digest, opts); rerr == nil && isIdx {
				platDigest = resolvedPlats[arch]
			} else if rerr != nil && isContextErr(rerr) {
				return LockSignature{}, rerr
			}
		}
	}
	if platDigest != "" && platDigest != digest {
		pvs, pErr, perr := verifyOneDigest(ctx, refStr, platDigest, policy, opts)
		if perr != nil {
			return LockSignature{}, perr
		}
		if pvs != nil {
			return LockSignature{
				Arch:           arch,
				PlatformDigest: platDigest,
				SignedBy:       pvs.Identity,
				Policy:         policyHash,
			}, nil
		}
		bestErr = pickBetterSigError(bestErr, pErr)
	}
	return LockSignature{}, formatSignatureError(refStr, digest, policy, bestErr)
}

func verifyOneDigest(
	ctx context.Context,
	refStr, targetDigest string,
	policy sigstore.ImagePolicy,
	opts PullOptions,
) (*sigstore.VerifiedSignature, *sigstore.ImageSignatureError, error) {
	sigs, err := FetchSignatures(ctx, refStr, targetDigest, opts)
	if err != nil {
		return nil, nil, err
	}
	if len(sigs) == 0 {
		return nil, &sigstore.ImageSignatureError{
			Kind:         sigstore.SigErrMissing,
			WantIdentity: strings.TrimSpace(policy.Identity),
			WantIssuer:   strings.TrimSpace(policy.Issuer),
		}, nil
	}
	var bestErr *sigstore.ImageSignatureError
	for _, s := range sigs {
		var (
			vs   sigstore.VerifiedSignature
			verr error
		)
		if s.Legacy != nil {
			vs, verr = sigstore.VerifyLegacyCosignSignature(policy, *s.Legacy, targetDigest)
		} else {
			vs, verr = sigstore.VerifySigstoreBundle(policy, s.BundleJSON, targetDigest)
		}
		if verr == nil {
			return &vs, nil, nil
		}
		var se *sigstore.ImageSignatureError
		if errors.As(verr, &se) {
			bestErr = pickBetterSigError(bestErr, se)
		} else {
			bestErr = pickBetterSigError(bestErr, &sigstore.ImageSignatureError{
				Kind:   sigstore.SigErrInvalid,
				Detail: verr.Error(),
				Err:    verr,
			})
		}
	}
	return nil, bestErr, nil
}

func pickBetterSigError(a, b *sigstore.ImageSignatureError) *sigstore.ImageSignatureError {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	if sigErrRank(b.Kind) > sigErrRank(a.Kind) {
		return b
	}
	return a
}

func sigErrRank(k sigstore.SigErrorKind) int {
	switch k {
	case sigstore.SigErrIdentity:
		return 4
	case sigstore.SigErrUntrustedKey:
		return 3
	case sigstore.SigErrInvalid:
		return 2
	case sigstore.SigErrMissing:
		return 1
	default:
		return 0
	}
}

func formatSignatureError(refStr, digest string, policy sigstore.ImagePolicy, se *sigstore.ImageSignatureError) *Error {
	label := digestRefLabel(refStr, digest)
	wantID := strings.TrimSpace(policy.Identity)
	wantIssuer := strings.TrimSpace(policy.Issuer)
	if se == nil || se.Kind == sigstore.SigErrMissing {
		return &Error{
			Code:    CodeSignature,
			Message: label + " has no signature",
			Hint:    "Sign it with cosign, or remove `[sandbox.image_policy]` from config.toml.",
		}
	}
	switch se.Kind {
	case sigstore.SigErrIdentity:
		if se.ActualIdentity != "" && se.ActualIdentity != wantID {
			return &Error{
				Code:    CodeSignature,
				Message: fmt.Sprintf("%s is signed by `%s`, and the image policy wants `%s`", label, se.ActualIdentity, wantID),
				Hint:    fmt.Sprintf("Sign it as `%s`, or change `identity` in `[sandbox.image_policy]`.", wantID),
				Err:     se,
			}
		}
		if se.ActualIssuer != "" && se.ActualIssuer != wantIssuer {
			return &Error{
				Code:    CodeSignature,
				Message: fmt.Sprintf("%s is signed with issuer `%s`, and the image policy wants `%s`", label, se.ActualIssuer, wantIssuer),
				Hint:    fmt.Sprintf("Sign it with `%s`, or change `issuer` in `[sandbox.image_policy]`.", wantIssuer),
				Err:     se,
			}
		}
		return &Error{
			Code:    CodeSignature,
			Message: label + " has no signature that `[sandbox.image_policy]` accepts",
			Hint:    "Sign it with cosign, or change `[sandbox.image_policy]` in config.toml.",
			Err:     se,
		}
	case sigstore.SigErrUntrustedKey:
		return &Error{
			Code:    CodeSignature,
			Message: fmt.Sprintf("the signature of %s uses a Sigstore key that this client does not know", label),
			Hint:    fmt.Sprintf("Update %s, or set `trusted_root` in `[sandbox.image_policy]`.", brand.Name),
			Err:     se,
		}
	default:
		detail := se.Detail
		if detail == "" {
			detail = se.Error()
		}
		return &Error{
			Code:    CodeSignature,
			Message: fmt.Sprintf("the signature of %s is not valid: %s", label, detail),
			Hint:    "Sign it with cosign, or check `[sandbox.image_policy]` in config.toml.",
			Err:     se,
		}
	}
}

func digestRefLabel(refStr, digest string) string {
	sd := shortDigest(digest)
	if ref, err := parseRef(strings.TrimSpace(refStr), true); err == nil {
		return ref.Context().Name() + "@" + sd
	}
	base := strings.TrimSpace(refStr)
	if i := strings.IndexByte(base, '@'); i > 0 {
		base = base[:i]
	}
	if base == "" {
		return sd
	}
	return base + "@" + sd
}
