package image

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/iamlakshya/simstim/internal/supply/launch"
)

// PullOptions configures registry access for Resolve and Fetch.
type PullOptions struct {
	// Keychain provides registry credentials. When nil, Fetch uses anonymous
	// access (host pulls never carry credentials; spec 20.2 step 2).
	Keychain authn.Keychain
	// Transport overrides the HTTP round-tripper (used in tests).
	Transport http.RoundTripper
	// MaxManifestBytes caps manifest and index payloads (default 4 MiB).
	MaxManifestBytes int64
	// Insecure allows plain HTTP registries (used only in local tests).
	Insecure bool
}

// Resolved holds the pinned digest of an OCI reference.
type Resolved struct {
	Ref             string
	Digest          string
	IsIndex         bool
	ManifestChecked bool
	Platforms       map[string]string
}

// Resolve resolves refStr to a pinned sha256 digest using go-containerregistry.
// "default" returns the pinned official buildpack-deps:trixie-scm digest with no
// network call. A reference that already carries @sha256:... returns that digest
// without contacting the registry (spec 20.8).
func Resolve(ctx context.Context, refStr string, opts PullOptions) (*Resolved, error) {
	canonical, pinned, isDefault := ResolveDefault(refStr)
	if isDefault {
		plats := make(map[string]string, len(defaultPlatforms))
		for arch, p := range defaultPlatforms {
			plats[arch] = p.PlatformDigest
		}
		return &Resolved{Ref: canonical, Digest: pinned, IsIndex: true, ManifestChecked: true, Platforms: plats}, nil
	}

	ref, err := parseRef(canonical, opts.Insecure)
	if err != nil {
		return nil, badLayer(canonical, fmt.Sprintf("invalid image reference: %v", err), err)
	}
	if d, ok := ref.(name.Digest); ok {
		if _, err := ParseSHA256(d.DigestStr()); err != nil {
			return nil, digestMismatch(canonical, err.Error(), err)
		}
		return &Resolved{Ref: ref.String(), Digest: d.DigestStr()}, nil
	}

	desc, err := remote.Get(ref, remoteOpts(ctx, canonical, opts)...)
	if err != nil {
		return nil, classifyRemoteError(canonical, err)
	}
	maxManifest := opts.MaxManifestBytes
	if maxManifest <= 0 {
		maxManifest = MaxManifestBytes
	}
	if int64(len(desc.Manifest)) > maxManifest {
		return nil, badLayer(canonical, fmt.Sprintf("manifest exceeds %d bytes", maxManifest), nil)
	}

	res := &Resolved{
		Ref:             ref.String(),
		Digest:          desc.Digest.String(),
		IsIndex:         desc.MediaType.IsIndex(),
		ManifestChecked: true,
		Platforms:       collectIndexPlatforms(desc),
	}
	return res, nil
}

func collectIndexPlatforms(desc *remote.Descriptor) map[string]string {
	platforms := make(map[string]string)
	if !desc.MediaType.IsIndex() {
		return platforms
	}
	idx, err := desc.ImageIndex()
	if err != nil {
		return platforms
	}
	im, err := idx.IndexManifest()
	if err != nil {
		return platforms
	}
	for _, m := range im.Manifests {
		if m.Platform == nil || m.Platform.OS != "linux" || m.Platform.Architecture == "" {
			continue
		}
		if _, exists := platforms[m.Platform.Architecture]; !exists {
			platforms[m.Platform.Architecture] = m.Digest.String()
		}
	}
	return platforms
}

// Fetch pulls an OCI image strictly by pinned sha256 digest and selects the
// linux/<arch> image manifest. It returns the v1.Image and the resolved
// platform manifest digest.
func Fetch(ctx context.Context, refStr, digest, arch string, opts PullOptions) (v1.Image, string, error) {
	if _, err := ParseSHA256(digest); err != nil {
		return nil, "", digestMismatch(refStr, err.Error(), err)
	}
	if arch == "" {
		arch = "amd64"
	}
	canonical, _, _ := ResolveDefault(refStr)
	ref, err := parseRef(canonical, opts.Insecure)
	if err != nil {
		return nil, "", badLayer(canonical, fmt.Sprintf("invalid image reference: %v", err), err)
	}
	pinnedRef := ref.Context().Digest(digest)

	tr, ro := remoteOptsWithTransport(ctx, canonical, opts)
	desc, err := remote.Get(pinnedRef, ro...)
	if err != nil {
		return nil, "", classifyRemoteError(canonical, err)
	}
	if desc.Digest.String() != digest {
		return nil, "", digestMismatch(canonical, fmt.Sprintf("got manifest %s, expected %s", desc.Digest, digest), nil)
	}
	maxManifest := effectiveManifestLimit(opts.MaxManifestBytes)
	if int64(len(desc.Manifest)) > maxManifest {
		return nil, "", badLayer(canonical, fmt.Sprintf("manifest exceeds %d bytes", maxManifest), nil)
	}

	if desc.MediaType.IsIndex() {
		idx, err := desc.ImageIndex()
		if err != nil {
			return nil, "", badLayer(canonical, "could not read image index", err)
		}
		return selectPlatformFromIndex(idx, canonical, arch, maxManifest, "", tr)
	}
	if desc.MediaType.IsImage() {
		img, err := desc.Image()
		if err != nil {
			return nil, "", badLayer(canonical, "could not read image manifest", err)
		}
		if err := checkPlatformArchWithLimit(img, canonical, arch, maxManifest, "", tr); err != nil {
			return nil, "", err
		}
		return img, digest, nil
	}
	return nil, "", badLayer(canonical, fmt.Sprintf("unsupported manifest media type %q", desc.MediaType), nil)
}

// FetchFromLayout loads an OCI image or index by digest from a local OCI layout
// directory (created with go-containerregistry's layout package).
func FetchFromLayout(layoutDir, digest, arch string) (v1.Image, string, error) {
	if _, err := ParseSHA256(digest); err != nil {
		return nil, "", digestMismatch(layoutDir, err.Error(), err)
	}
	if arch == "" {
		arch = "amd64"
	}
	p, err := layout.FromPath(layoutDir)
	if err != nil {
		return nil, "", badLayer(layoutDir, "could not open OCI layout", err)
	}
	h, err := v1.NewHash(digest)
	if err != nil {
		return nil, "", digestMismatch(layoutDir, err.Error(), err)
	}
	if fi, serr := os.Stat(filepath.Join(layoutDir, "index.json")); serr == nil && fi.Size() > MaxManifestBytes {
		return nil, "", badLayer(layoutDir, fmt.Sprintf("layout index is %d bytes, over the %d byte limit", fi.Size(), MaxManifestBytes), nil)
	}
	if idx, err := p.ImageIndex(); err == nil {
		img, platDigest, found, ierr := fetchFromLayoutIndex(idx, h, layoutDir, digest, arch)
		if ierr != nil || found {
			return img, platDigest, ierr
		}
	}
	if err := checkLayoutBlobLimit(layoutDir, h, MaxManifestBytes, "manifest"); err != nil {
		return nil, "", err
	}
	img, err := p.Image(h)
	if err != nil {
		return nil, "", &Error{
			Code:    CodeNotFound,
			Message: fmt.Sprintf("digest %s not found in layout %s", digest, layoutDir),
			Hint:    "Check the digest and try again.",
			Err:     err,
		}
	}
	if err := checkPlatformArchWithLimit(img, layoutDir, arch, MaxManifestBytes, layoutDir, nil); err != nil {
		return nil, "", err
	}
	return img, digest, nil
}

func fetchFromLayoutIndex(idx v1.ImageIndex, h v1.Hash, layoutDir, digest, arch string) (v1.Image, string, bool, error) {
	if idxDigest, err := idx.Digest(); err == nil && idxDigest == h {
		img, plat, err := selectPlatformFromIndex(idx, layoutDir, arch, MaxManifestBytes, layoutDir, nil)
		return img, plat, true, err
	}
	im, err := idx.IndexManifest()
	if err != nil {
		return nil, "", true, badLayer(layoutDir, "could not decode layout index", err)
	}
	for _, m := range im.Manifests {
		if m.Digest != h {
			continue
		}
		if m.MediaType.IsIndex() {
			if err := checkLayoutBlobLimit(layoutDir, h, MaxManifestBytes, "nested index"); err != nil {
				return nil, "", true, err
			}
			sub, err := idx.ImageIndex(h)
			if err != nil {
				return nil, "", true, badLayer(layoutDir, "could not read nested index", err)
			}
			img, plat, err := selectPlatformFromIndex(sub, layoutDir, arch, MaxManifestBytes, layoutDir, nil)
			return img, plat, true, err
		}
		if err := checkLayoutBlobLimit(layoutDir, h, MaxManifestBytes, "manifest"); err != nil {
			return nil, "", true, err
		}
		img, err := idx.Image(h)
		if err != nil {
			return nil, "", true, badLayer(layoutDir, "could not read image from layout", err)
		}
		if err := checkPlatformArchWithLimit(img, layoutDir, arch, MaxManifestBytes, layoutDir, nil); err != nil {
			return nil, "", true, err
		}
		return img, digest, true, nil
	}
	return nil, "", false, nil
}

func selectPlatformFromIndex(idx v1.ImageIndex, ref, arch string, maxManifest int64, layoutDir string, tr *manifestLimitTransport) (v1.Image, string, error) {
	im, err := idx.IndexManifest()
	if err != nil {
		return nil, "", badLayer(ref, "could not decode image index", err)
	}
	var match *v1.Descriptor
	for i := range im.Manifests {
		m := &im.Manifests[i]
		if m.Platform == nil {
			continue
		}
		if m.Platform.OS == "linux" && m.Platform.Architecture == arch {
			match = m
			break
		}
	}
	if match == nil {
		return nil, "", &Error{
			Code:    CodeNotFound,
			Message: fmt.Sprintf("%s has no linux/%s manifest", refLabel(ref), arch),
			Hint:    "Use an image that supports linux/" + arch + ".",
		}
	}
	if match.Size < 0 || match.Size > maxManifest {
		return nil, "", badLayer(ref, fmt.Sprintf("platform manifest is %d bytes, over the %d byte limit", match.Size, maxManifest), nil)
	}
	if layoutDir != "" {
		if err := checkLayoutBlobLimit(layoutDir, match.Digest, maxManifest, "platform manifest"); err != nil {
			return nil, "", err
		}
	}
	img, err := idx.Image(match.Digest)
	if err != nil {
		return nil, "", classifyRemoteError(ref, err)
	}
	gotDigest, err := img.Digest()
	if err != nil {
		return nil, "", badLayer(ref, "could not hash platform manifest", err)
	}
	if gotDigest != match.Digest {
		return nil, "", digestMismatch(ref, fmt.Sprintf("platform manifest %s does not match %s", gotDigest, match.Digest), nil)
	}
	if err := checkPlatformArchWithLimit(img, ref, arch, maxManifest, layoutDir, tr); err != nil {
		return nil, "", err
	}
	return img, match.Digest.String(), nil
}

func checkPlatformArch(img v1.Image, ref, wantArch string) error {
	return checkPlatformArchWithLimit(img, ref, wantArch, MaxManifestBytes, "", nil)
}

func checkPlatformArchWithLimit(img v1.Image, ref, wantArch string, maxConfig int64, layoutDir string, tr *manifestLimitTransport) error {
	maxConfig = effectiveManifestLimit(maxConfig)
	if err := checkConfigSizeLimit(img, ref, maxConfig, layoutDir, tr); err != nil {
		return err
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return classifyRemoteError(ref, err)
	}
	if cfg == nil {
		return nil
	}
	if cfg.OS != "" && cfg.OS != "linux" {
		return badLayer(ref, fmt.Sprintf("image OS is %q, expected linux", cfg.OS), nil)
	}
	if cfg.Architecture != "" && cfg.Architecture != wantArch {
		return &Error{
			Code:    CodeNotFound,
			Message: fmt.Sprintf("%s is for linux/%s, not linux/%s", refLabel(ref), cfg.Architecture, wantArch),
			Hint:    "Use an image built for linux/" + wantArch + ".",
		}
	}
	return nil
}

func checkConfigSizeLimit(img v1.Image, ref string, maxConfig int64, layoutDir string, tr *manifestLimitTransport) error {
	m, err := img.Manifest()
	if err != nil {
		return classifyRemoteError(ref, err)
	}
	if m == nil {
		return nil
	}
	if m.Config.Size < 0 || m.Config.Size > maxConfig {
		return badLayer(ref, fmt.Sprintf("image config is %d bytes, over the %d byte limit", m.Config.Size, maxConfig), nil)
	}
	if tr != nil && m.Config.Digest.Hex != "" {
		tr.capBlob(m.Config.Digest.String(), maxConfig)
	}
	if layoutDir != "" {
		if err := checkLayoutBlobLimit(layoutDir, m.Config.Digest, maxConfig, "image config"); err != nil {
			return err
		}
	}
	return nil
}

func checkLayoutBlobLimit(layoutDir string, h v1.Hash, limit int64, kind string) error {
	if layoutDir == "" || h.Algorithm == "" || h.Hex == "" {
		return nil
	}
	blobPath := filepath.Join(layoutDir, "blobs", h.Algorithm, h.Hex)
	if fi, serr := os.Stat(blobPath); serr == nil && fi.Size() > limit {
		return badLayer(layoutDir, fmt.Sprintf("%s is %d bytes, over the %d byte limit", kind, fi.Size(), limit), nil)
	}
	return nil
}

func parseRef(refStr string, insecure bool) (name.Reference, error) {
	var opts []name.Option
	if insecure {
		opts = append(opts, name.Insecure)
	}
	ref, err := name.ParseReference(refStr, opts...)
	if err != nil {
		return nil, fmt.Errorf("parse reference %q: %w", refStr, err)
	}
	return ref, nil
}

func effectiveManifestLimit(v int64) int64 {
	if v <= 0 {
		return MaxManifestBytes
	}
	return v
}

func remoteOpts(ctx context.Context, ref string, opts PullOptions) []remote.Option {
	_, ro := remoteOptsWithTransport(ctx, ref, opts)
	return ro
}

func remoteOptsWithTransport(ctx context.Context, ref string, opts PullOptions) (*manifestLimitTransport, []remote.Option) {
	ro := []remote.Option{remote.WithContext(ctx)}
	if opts.Keychain != nil {
		ro = append(ro, remote.WithAuthFromKeychain(opts.Keychain))
	} else {
		ro = append(ro, remote.WithAuth(authn.Anonymous))
	}
	base := opts.Transport
	if base == nil {
		base = remote.DefaultTransport
	}
	tr := &manifestLimitTransport{
		base:  base,
		limit: effectiveManifestLimit(opts.MaxManifestBytes),
		ref:   ref,
	}
	ro = append(ro, remote.WithTransport(tr))
	return tr, ro
}

func classifyRemoteError(ref string, err error) error {
	if ie, ok := AsError(err); ok {
		return ie
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return &Error{
		Code:    CodeBadLayer,
		Message: fmt.Sprintf("could not fetch %s: %v", refLabel(ref), err),
		Hint:    "Check the image name, your network and registry access, then try again.",
		Err:     err,
	}
}

// ParseSHA256 validates "sha256:<64 lowercase hex>" and returns the hex part.
func ParseSHA256(digest string) (string, error) {
	hexPart, ok := strings.CutPrefix(digest, "sha256:")
	if !ok {
		return "", fmt.Errorf("digest %q must have a sha256 prefix", digest)
	}
	if !launch.IsLowerSHA256Hex(hexPart) {
		return "", fmt.Errorf("digest %q must have 64 lowercase hex characters", digest)
	}
	return hexPart, nil
}
