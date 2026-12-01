package client

import (
	"context"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/supply/sigstore"
)

// ImagesLockPath is the laptop-side image pin file (~/.config/<name>/images.lock).
func ImagesLockPath() string { return DefaultStore().ImagesLockPath() }

// imageResolveFunc resolves a non-default reference on the laptop. Tests may
// replace it with an offline stub.
var imageResolveFunc = func(ctx context.Context, ref string) (*image.Resolved, error) {
	return image.Resolve(ctx, ref, image.PullOptions{Keychain: authn.DefaultKeychain})
}

// imageVerifyFunc fetches and verifies cosign signatures for a pinned digest on
// the laptop. Tests may replace it with an offline stub.
var imageVerifyFunc = func(ctx context.Context, ref, digest, arch string, platforms map[string]string, policy sigstore.ImagePolicy) (image.LockSignature, error) {
	return image.VerifyImageSignature(ctx, ref, digest, arch, platforms, policy, image.PullOptions{Keychain: authn.DefaultKeychain})
}

// imageResolveDigestPlatformsFunc fetches a manifest strictly by pinned digest
// on the laptop to verify which platform digest belongs to an index.
var imageResolveDigestPlatformsFunc = func(ctx context.Context, ref, digest string) (bool, map[string]string, error) {
	return image.ResolveDigestPlatforms(ctx, ref, digest, image.PullOptions{Keychain: authn.DefaultKeychain})
}

func (c *Conn) needImages() error {
	if c.HasFeature("images") {
		return nil
	}
	return &UserError{
		Msg:  "the helper on " + c.Host.Name + " is too old for session images",
		Hint: brand.Name + " host add " + c.Host.Name + " (updates the helper)",
		Code: "wall_helper_old",
	}
}

// Images lists the converted session images stored on the host.
func (c *Conn) Images(ctx context.Context) ([]api.ImageRecord, error) {
	if err := c.needImages(); err != nil {
		return nil, err
	}
	var out []api.ImageRecord
	err := c.Call(ctx, api.OpImageLs, nil, &out)
	return out, err
}

// PullImage asks the host to pull and convert a pinned OCI image by digest.
func (c *Conn) PullImage(ctx context.Context, args api.ImagePullArgs) (api.ImageRecord, error) {
	if err := c.needImages(); err != nil {
		return api.ImageRecord{}, err
	}
	var out api.ImageRecord
	err := c.Call(ctx, api.OpImagePull, args, &out)
	return out, err
}

// RemoveImage deletes one stored session image from the host.
func (c *Conn) RemoveImage(ctx context.Context, digest string) (api.ImageRecord, error) {
	if err := c.needImages(); err != nil {
		return api.ImageRecord{}, err
	}
	var out api.ImageRecord
	err := c.Call(ctx, api.OpImageRm, api.ImageRemoveArgs{Digest: digest}, &out)
	if err == nil {
		c.forgetVerifiedImages(digest, out.Ref, out.Digest, out.PlatformDigest)
	}
	return out, err
}

// BuildAgentsDisk asks the host to rebuild its read-only agents disk.
func (c *Conn) BuildAgentsDisk(ctx context.Context) (api.AgentsDiskRecord, error) {
	if err := c.needImages(); err != nil {
		return api.AgentsDiskRecord{}, err
	}
	var out api.AgentsDiskRecord
	err := c.Call(ctx, api.OpImageAgents, nil, &out)
	return out, err
}

// EnsureAgentsDisk asks the host to reuse or rebuild its read-only agents disk
// so it matches the agents currently installed on the host.
func (c *Conn) EnsureAgentsDisk(ctx context.Context) (api.AgentsDiskRecord, error) {
	if err := c.needImages(); err != nil {
		return api.AgentsDiskRecord{}, err
	}
	var out api.AgentsDiskRecord
	err := c.Call(ctx, api.OpImageAgentsEnsure, nil, &out)
	return out, err
}

// ImagePinResult describes the resolved, pinned reference ready for PullImage
// or starting a walled session.
type ImagePinResult struct {
	Ref            string
	Digest         string
	PlatformDigest string
	IsDefault      bool
	NewlyPinned    bool
	PreviousDigest string
	Entry          image.LockEntry
}

// HostImageArg returns the exact digest to pass to the host so a session start
// boots only the pinned image digest and never lets the host resolve a tag.
func (r ImagePinResult) HostImageArg() string {
	if r.IsDefault {
		return image.DefaultName
	}
	if r.PlatformDigest != "" {
		return r.PlatformDigest
	}
	if r.Digest != "" {
		return r.Digest
	}
	return r.Ref
}

// ApplyToNewArgs applies a resolved pin to NewArgs. For host-saved images it
// preserves the friendly ref name alongside the pinned digest and root hash;
// for OCI images it passes the exact pinned platform or manifest digest.
func (r ImagePinResult) ApplyToNewArgs(a *NewArgs) {
	if r.IsDefault {
		return
	}
	if r.Entry.HostID != "" {
		a.Image = r.Ref
		a.ImageDigest = r.Digest
		if len(r.Entry.Platforms) == 1 {
			a.ImageRootHash = r.Entry.Platforms[0].RootHash
		}
		return
	}
	a.Image = r.HostImageArg()
}

// ResolveAndPinImage resolves ref on the laptop and pins it in images.lock
// using the current config.toml [sandbox.image_policy] settings.
func ResolveAndPinImage(ctx context.Context, ref, hostName string, update bool) (ImagePinResult, error) {
	settings, err := storeFromContext(ctx).LoadSettingsStrict()
	if err != nil {
		return ImagePinResult{}, err
	}
	return ResolveAndPinImageForHost(ctx, settings, ref, hostName, "", update)
}

// ResolveAndPinImageForHost resolves ref on the laptop, enforces
// [sandbox.image_policy] for arch before writing or moving a pin, and records
// the pin (and accepted signature, when configured) in images.lock (spec 20.8).
func ResolveAndPinImageForHost(ctx context.Context, settings Settings, ref, hostName, arch string, update bool) (ImagePinResult, error) {
	canonical, pinned, isDefault := image.ResolveDefault(ref)
	if isDefault {
		return defaultPinResult(canonical, pinned, arch), nil
	}
	policy, policyHash, err := validateImagePolicy(settings)
	if err != nil {
		return ImagePinResult{}, err
	}

	resolved, err := imageResolveFunc(ctx, canonical)
	if err != nil {
		return ImagePinResult{}, clientImageError(err)
	}
	lockPath := storeFromContext(ctx).ImagesLockPath()
	lf, err := image.LoadLock(lockPath)
	if err != nil {
		return ImagePinResult{}, clientImageError(err)
	}
	existing, hasExisting := lf.Find(resolved.Ref)
	if hasExisting && existing.Digest != resolved.Digest && !update {
		return ImagePinResult{}, clientImageError(image.MovedError(resolved.Ref, resolved.Digest, existing.Digest, hostName))
	}

	var lockSig *image.LockSignature
	if policy.Enabled() {
		sig, verr := verifyIfNeeded(ctx, resolved.Ref, resolved.Digest, arch, resolved.Platforms, existing, hasExisting && existing.Digest == resolved.Digest, policy, policyHash)
		if verr != nil {
			return ImagePinResult{}, verr
		}
		lockSig = sig
	}

	entry, created, prev, err := image.PinWithSignature(lockPath, resolved.Ref, resolved.Digest, hostName, update, lockSig)
	if err != nil {
		return ImagePinResult{}, clientImageError(err)
	}
	return ImagePinResult{
		Ref:            resolved.Ref,
		Digest:         resolved.Digest,
		PlatformDigest: platformDigestFromLaptop(resolved, entry, arch),
		NewlyPinned:    created,
		PreviousDigest: prev,
		Entry:          entry,
	}, nil
}

// EnsurePinnedImageForStart prepares a session image on the laptop for `new`
// and `run` (spec 20.8 Pins step 5 & Signatures step 5). A tag already held in
// images.lock is NEVER re-resolved on the registry; an unpinned tag is resolved,
// checked against [sandbox.image_policy] if configured, and pinned. A change to
// [sandbox.image_policy] or an uncovered platform architecture re-verifies the
// pinned digest without changing it.
func EnsurePinnedImageForStart(ctx context.Context, settings Settings, ref, hostName, arch string) (ImagePinResult, error) {
	canonical, pinnedDefault, isDefault := image.ResolveDefault(ref)
	if isDefault {
		return defaultPinResult(canonical, pinnedDefault, arch), nil
	}
	policy, policyHash, err := validateImagePolicy(settings)
	if err != nil {
		return ImagePinResult{}, err
	}

	lockPath := storeFromContext(ctx).ImagesLockPath()
	lf, err := image.LoadLock(lockPath)
	if err != nil {
		return ImagePinResult{}, clientImageError(err)
	}

	entry, hasExisting := findLockEntry(lf, canonical)
	if hasExisting {
		if entry.HostID != "" {
			if entry.HostID != hostName {
				return ImagePinResult{}, clientImageError(image.ElsewhereError(entry.Ref, entry.HostID))
			}
			return ImagePinResult{
				Ref:            entry.Ref,
				Digest:         entry.Digest,
				PlatformDigest: entry.Digest,
				Entry:          entry,
			}, nil
		}
		return ensureExistingPinForStart(ctx, lockPath, entry, arch, policy, policyHash)
	}

	// A bare digest ("sha256:...") without a repository has no tag to resolve.
	if strings.HasPrefix(canonical, "sha256:") {
		if policy.Enabled() {
			return ImagePinResult{}, &UserError{
				Msg:  canonical + " is not pinned in images.lock, so its signature cannot be fetched",
				Hint: "Pass the full OCI image reference (or run `" + brand.Name + " image pull <ref> <host>` first).",
				Code: image.CodeSignature,
				Kind: KindRefused,
			}
		}
		return ImagePinResult{Ref: canonical, Digest: canonical, PlatformDigest: canonical}, nil
	}

	// Unpinned ref: resolve on laptop, enforce image policy before pinning, then pin.
	resolved, err := imageResolveFunc(ctx, canonical)
	if err != nil {
		return ImagePinResult{}, clientImageError(err)
	}
	// Re-check in case canonicalization matched an already-pinned entry.
	if existing, ok := lf.Find(resolved.Ref); ok {
		return ensureExistingPinForStart(ctx, lockPath, existing, arch, policy, policyHash)
	}
	var lockSig *image.LockSignature
	if policy.Enabled() {
		sig, verr := verifyIfNeeded(ctx, resolved.Ref, resolved.Digest, arch, resolved.Platforms, image.LockEntry{}, false, policy, policyHash)
		if verr != nil {
			return ImagePinResult{}, verr
		}
		lockSig = sig
	}
	pinnedEntry, created, prev, err := image.PinWithSignature(lockPath, resolved.Ref, resolved.Digest, hostName, false, lockSig)
	if err != nil {
		return ImagePinResult{}, clientImageError(err)
	}
	return ImagePinResult{
		Ref:            pinnedEntry.Ref,
		Digest:         pinnedEntry.Digest,
		PlatformDigest: platformDigestFromLaptop(resolved, pinnedEntry, arch),
		NewlyPinned:    created,
		PreviousDigest: prev,
		Entry:          pinnedEntry,
	}, nil
}

func ensureExistingPinForStart(ctx context.Context, lockPath string, entry image.LockEntry, arch string, policy sigstore.ImagePolicy, policyHash string) (ImagePinResult, error) {
	if policy.Enabled() {
		sig, err := verifyIfNeeded(ctx, entry.Ref, entry.Digest, arch, nil, entry, true, policy, policyHash)
		if err != nil {
			return ImagePinResult{}, err
		}
		if sig != nil {
			updated, rerr := image.RecordSignature(lockPath, entry.Ref, entry.Digest, *sig)
			if rerr != nil {
				return ImagePinResult{}, clientImageError(rerr)
			}
			if updated.Ref != "" {
				entry = updated
			}
		}
	}
	return ImagePinResult{
		Ref:            entry.Ref,
		Digest:         entry.Digest,
		PlatformDigest: platformDigestFromLaptop(nil, entry, arch),
		Entry:          entry,
	}, nil
}

func verifyIfNeeded(
	ctx context.Context,
	ref, digest, arch string,
	platforms map[string]string,
	existing image.LockEntry,
	hasExisting bool,
	policy sigstore.ImagePolicy,
	policyHash string,
) (*image.LockSignature, error) {
	if hasExisting && existing.SatisfiesPolicy(arch, policy.Identity, policyHash) {
		return nil, nil
	}
	sig, err := imageVerifyFunc(ctx, ref, digest, arch, platforms, policy)
	if err != nil {
		return nil, clientImageError(err)
	}
	return &sig, nil
}

func findLockEntry(lf image.LockFile, rawRef string) (image.LockEntry, bool) {
	if e, ok := lf.Find(rawRef); ok {
		return e, true
	}
	if canon := image.CanonicalRef(rawRef, false); canon != rawRef {
		if e, ok := lf.Find(canon); ok {
			return e, true
		}
	}
	if canon := image.CanonicalRef(rawRef, true); canon != rawRef {
		if e, ok := lf.Find(canon); ok {
			return e, true
		}
	}
	if strings.HasPrefix(rawRef, "sha256:") {
		if e, ok := lf.FindByDigest(rawRef); ok {
			return e, true
		}
	}
	return image.LockEntry{}, false
}
