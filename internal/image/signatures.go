package image

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"

	"github.com/iamlakshya/simstim/internal/supply/sigstore"
)

const (
	maxReferrerManifests = 32
	maxLegacySigLayers   = 32

	cosignAnnotationSig       = "dev.cosignproject.cosign/signature"
	cosignAnnotationCert      = "dev.sigstore.cosign/certificate"
	cosignAnnotationChain     = "dev.sigstore.cosign/chain"
	cosignAnnotationBundle    = "dev.sigstore.cosign/bundle"
	cosignAnnotationTimestamp = "dev.sigstore.cosign/rfc3161timestamp"
)

// CanonicalRef returns go-containerregistry's normalised form of refStr when it
// parses as an OCI reference, or the trimmed input otherwise.
func CanonicalRef(refStr string, insecure bool) string {
	trimmed := strings.TrimSpace(refStr)
	if trimmed == "" || trimmed == DefaultName {
		return trimmed
	}
	ref, err := parseRef(trimmed, insecure)
	if err != nil {
		return trimmed
	}
	return ref.String()
}

// ResolveDigestPlatforms fetches the manifest at digest (without re-resolving
// any tag) and returns whether it is an OCI index or Docker manifest list,
// together with its linux/<arch> -> platform digest map.
func ResolveDigestPlatforms(ctx context.Context, refStr, digest string, opts PullOptions) (bool, map[string]string, error) {
	if _, err := ParseSHA256(digest); err != nil {
		return false, nil, digestMismatch(refStr, err.Error(), err)
	}
	ref, err := parseRef(strings.TrimSpace(refStr), opts.Insecure)
	if err != nil {
		return false, nil, badLayer(refStr, fmt.Sprintf("invalid image reference: %v", err), err)
	}
	desc, err := remote.Get(ref.Context().Digest(digest), remoteOpts(ctx, refStr, opts)...)
	if err != nil {
		return false, nil, classifyRemoteError(refStr, err)
	}
	if desc.Digest.String() != digest {
		return false, nil, digestMismatch(refStr, fmt.Sprintf("got manifest %s, expected %s", desc.Digest, digest), nil)
	}
	maxManifest := opts.MaxManifestBytes
	if maxManifest <= 0 {
		maxManifest = MaxManifestBytes
	}
	if int64(len(desc.Manifest)) > maxManifest {
		return false, nil, badLayer(refStr, fmt.Sprintf("manifest exceeds %d bytes", maxManifest), nil)
	}
	return desc.MediaType.IsIndex(), collectIndexPlatforms(desc), nil
}

// RegistrySignature is one signature artefact fetched from an OCI registry.
type RegistrySignature struct {
	BundleJSON []byte
	Legacy     *sigstore.LegacyCosignSignature
}

// FetchSignatures fetches cosign signatures attached to digest from the OCI
// registry in spec 20.8 order:
//  1. OCI 1.1 referrers API for application/vnd.dev.sigstore.bundle*.
//  2. OCI 1.1 referrers tag schema (sha256-<hex>).
//  3. Legacy cosign tag (sha256-<hex>.sig).
func FetchSignatures(ctx context.Context, refStr, digest string, opts PullOptions) ([]RegistrySignature, error) {
	hexDigest, err := ParseSHA256(digest)
	if err != nil {
		return nil, digestMismatch(refStr, err.Error(), err)
	}
	ref, err := parseRef(strings.TrimSpace(refStr), opts.Insecure)
	if err != nil {
		return nil, badLayer(refStr, fmt.Sprintf("invalid image reference: %v", err), err)
	}
	repo := ref.Context()
	ro := remoteOpts(ctx, refStr, opts)

	var out []RegistrySignature
	refBundles, err := fetchReferrerBundles(repo, digest, hexDigest, ro)
	if err != nil {
		return nil, classifyRemoteError(refStr, err)
	}
	out = append(out, refBundles...)

	legacySigs, err := fetchLegacySignatures(repo, hexDigest, ro)
	if err != nil {
		return nil, classifyRemoteError(refStr, err)
	}
	out = append(out, legacySigs...)
	return out, nil
}

func fetchReferrerBundles(repo name.Repository, digest, hexDigest string, ro []remote.Option) ([]RegistrySignature, error) {
	im, err := fetchReferrerIndex(repo, digest, hexDigest, ro)
	if err != nil || im == nil || len(im.Manifests) == 0 {
		return nil, err
	}
	var (
		out      []RegistrySignature
		firstErr error
	)
	inspected := 0
	for _, desc := range im.Manifests {
		if inspected >= maxReferrerManifests {
			break
		}
		if !isCandidateBundleDescriptor(desc) {
			continue
		}
		inspected++
		raw, ok, berr := fetchSingleBundleLayer(repo.Digest(desc.Digest.String()), ro)
		if berr != nil {
			if isContextErr(berr) {
				return nil, fmt.Errorf("fetch referrer bundle: %w", berr)
			}
			if firstErr == nil {
				firstErr = berr
			}
			continue
		}
		if ok {
			out = append(out, RegistrySignature{BundleJSON: raw})
		}
	}
	if len(out) == 0 && firstErr != nil {
		return nil, fmt.Errorf("fetch referrer bundle: %w", firstErr)
	}
	return out, nil
}

func fetchReferrerIndex(repo name.Repository, digest, hexDigest string, ro []remote.Option) (*v1.IndexManifest, error) {
	// go-containerregistry's remote.Referrers queries /v2/<repo>/referrers/<digest>
	// first and falls back to the sha256-<hex> referrers tag schema when the
	// endpoint returns 404, 400 or 406.
	idx, err := remote.Referrers(repo.Digest(digest), ro...)
	if err == nil && idx != nil {
		im, ierr := idx.IndexManifest()
		if ierr != nil {
			return nil, fmt.Errorf("read referrers index: %w", ierr)
		}
		if len(im.Manifests) > 0 {
			return im, nil
		}
	} else if err != nil {
		if !isRegistryNotFound(err) && !isUnsupportedReferrerStatus(err) {
			return nil, fmt.Errorf("fetch referrers: %w", err)
		}
	}

	// Explicit fallback to the OCI 1.1 referrers tag schema (sha256-<hex>) only
	// when /referrers/ returned an empty index, 404, or an unsupported status
	// code (400/405/406/501).
	tagIdx, terr := remote.Index(repo.Tag("sha256-"+hexDigest), ro...)
	if terr != nil {
		if isRegistryNotFound(terr) || isUnsupportedReferrerStatus(terr) {
			return nil, nil
		}
		return nil, fmt.Errorf("fetch referrers tag: %w", terr)
	}
	im, ierr := tagIdx.IndexManifest()
	if ierr != nil {
		return nil, fmt.Errorf("read referrers tag index: %w", ierr)
	}
	return im, nil
}

func isCandidateBundleDescriptor(desc v1.Descriptor) bool {
	if desc.ArtifactType != "" && !strings.HasPrefix(desc.ArtifactType, sigstore.SigstoreBundleMediaTypePrefix) {
		return false
	}
	if pred := desc.Annotations[sigstore.BundlePredicateAnnotation]; pred != "" && pred != sigstore.CosignSignPredicateType {
		return false
	}
	return true
}

func fetchSingleBundleLayer(manifestRef name.Digest, ro []remote.Option) ([]byte, bool, error) {
	img, err := remote.Image(manifestRef, ro...)
	if err != nil {
		return nil, false, fmt.Errorf("fetch referrer manifest: %w", err)
	}
	manifest, err := img.Manifest()
	if err != nil {
		return nil, false, fmt.Errorf("read referrer manifest: %w", err)
	}
	if pred := manifest.Annotations[sigstore.BundlePredicateAnnotation]; pred != "" && pred != sigstore.CosignSignPredicateType {
		return nil, false, nil
	}
	layers, err := img.Layers()
	if err != nil {
		return nil, false, fmt.Errorf("read referrer layers: %w", err)
	}
	if len(layers) != 1 {
		return nil, false, nil
	}
	mt, err := layers[0].MediaType()
	if err != nil {
		return nil, false, fmt.Errorf("read referrer layer media type: %w", err)
	}
	if !strings.HasPrefix(string(mt), sigstore.SigstoreBundleMediaTypePrefix) {
		return nil, false, nil
	}
	b, err := readVerifiedLayerBytes(layers[0], sigstore.MaxSignatureBundleBytes)
	if err != nil {
		return nil, false, err
	}
	return b, true, nil
}

func fetchLegacySignatures(repo name.Repository, hexDigest string, ro []remote.Option) ([]RegistrySignature, error) {
	sigTag := repo.Tag("sha256-" + hexDigest + ".sig")
	img, err := remote.Image(sigTag, ro...)
	if err != nil {
		if isRegistryNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("fetch legacy signature tag: %w", err)
	}
	manifest, err := img.Manifest()
	if err != nil {
		return nil, fmt.Errorf("read legacy signature manifest: %w", err)
	}
	layers, err := img.Layers()
	if err != nil {
		return nil, fmt.Errorf("read legacy signature layers: %w", err)
	}
	var (
		out      []RegistrySignature
		firstErr error
	)
	inspected := 0
	for i, desc := range manifest.Layers {
		if inspected >= maxLegacySigLayers || i >= len(layers) {
			break
		}
		if string(desc.MediaType) != sigstore.SimpleSigningMediaType {
			continue
		}
		inspected++
		payload, rerr := readVerifiedLayerBytes(layers[i], sigstore.MaxSignatureBundleBytes)
		if rerr != nil {
			if isContextErr(rerr) {
				return nil, rerr
			}
			if firstErr == nil {
				firstErr = rerr
			}
			continue
		}
		out = append(out, RegistrySignature{
			Legacy: &sigstore.LegacyCosignSignature{
				Payload:              payload,
				PayloadDigestHex:     desc.Digest.Hex,
				SignatureB64:         desc.Annotations[cosignAnnotationSig],
				CertPEM:              desc.Annotations[cosignAnnotationCert],
				ChainPEM:             desc.Annotations[cosignAnnotationChain],
				BundleJSON:           desc.Annotations[cosignAnnotationBundle],
				RFC3161TimestampJSON: desc.Annotations[cosignAnnotationTimestamp],
			},
		})
	}
	if len(out) == 0 && firstErr != nil {
		return nil, fmt.Errorf("fetch legacy signature layer: %w", firstErr)
	}
	return out, nil
}

func readVerifiedLayerBytes(layer v1.Layer, limit int64) ([]byte, error) {
	size, err := layer.Size()
	if err == nil && size > limit {
		return nil, fmt.Errorf("signature blob is %d bytes, over the %d byte limit", size, limit)
	}
	wantDigest, err := layer.Digest()
	if err != nil {
		return nil, fmt.Errorf("read signature layer digest: %w", err)
	}
	rc, err := layer.Compressed()
	if err != nil {
		return nil, fmt.Errorf("fetch signature layer: %w", err)
	}
	defer rc.Close()

	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read signature layer: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("signature blob exceeds %d bytes", limit)
	}
	if wantDigest.Algorithm == "sha256" && wantDigest.Hex != "" {
		sum := sha256.Sum256(data)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), wantDigest.Hex) {
			return nil, errors.New("signature blob digest mismatch")
		}
	}
	return data, nil
}

func isRegistryNotFound(err error) bool {
	var terr *transport.Error
	if errors.As(err, &terr) {
		if terr.StatusCode == http.StatusNotFound {
			return true
		}
		for _, diag := range terr.Errors {
			if diag.Code == transport.ManifestUnknownErrorCode || diag.Code == transport.NameUnknownErrorCode {
				return true
			}
		}
	}
	return false
}

func isUnsupportedReferrerStatus(err error) bool {
	var terr *transport.Error
	if errors.As(err, &terr) {
		switch terr.StatusCode {
		case http.StatusBadRequest, http.StatusMethodNotAllowed, http.StatusNotAcceptable, http.StatusNotImplemented:
			return true
		}
	}
	return false
}

func isContextErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}
