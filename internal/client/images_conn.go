package client

import (
	"context"
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/image"
	"github.com/iamlakshya/simstim/internal/supply/sigstore"
)

func defaultPinResult(canonical, pinned, arch string) ImagePinResult {
	platDigest := ""
	if arch != "" {
		if dp, err := image.DefaultForArch(arch); err == nil {
			platDigest = dp.PlatformDigest
		}
	}
	return ImagePinResult{
		Ref:            canonical,
		Digest:         pinned,
		PlatformDigest: platDigest,
		IsDefault:      true,
	}
}

func validateImagePolicy(st *Store, settings Settings) (sigstore.ImagePolicy, string, error) {
	policy := settings.Sandbox.ImagePolicy.ToSupplyIn(st)
	if err := policy.Validate(); err != nil {
		return sigstore.ImagePolicy{}, "", &UserError{
			Msg:  err.Error(),
			Hint: brand.Name + " config check",
			Code: image.CodeSignature,
			Kind: KindRefused,
		}
	}
	policyHash, err := policy.Hash()
	if err != nil {
		return sigstore.ImagePolicy{}, "", &UserError{
			Msg:  err.Error(),
			Hint: brand.Name + " config check",
			Code: image.CodeSignature,
			Kind: KindRefused,
		}
	}
	return policy, policyHash, nil
}

func platformDigestFromLaptop(resolved *image.Resolved, entry image.LockEntry, arch string) string {
	arch = strings.TrimSpace(arch)
	if arch == "" {
		return ""
	}
	if p, ok := entry.Platform(arch); ok && strings.TrimSpace(p.Digest) != "" {
		return strings.TrimSpace(p.Digest)
	}
	if resolved != nil {
		if d := strings.TrimSpace(resolved.Platforms[arch]); d != "" {
			return d
		}
		if resolved.ManifestChecked && !resolved.IsIndex {
			return strings.TrimSpace(resolved.Digest)
		}
	}
	return ""
}

// VerifyPulledImageRecord validates a host's image.pull reply against the
// laptop's pinned digest, target architecture and laptop-verified platform
// digest so no host reply can substitute another digest or poison images.lock
// (spec 20.8). On success it returns the laptop-verified platform digest.
func VerifyPulledImageRecord(ctx context.Context, pin ImagePinResult, arch string, rec api.ImageRecord) (string, error) {
	return verifyPulledImageRecord(ctx, pin, "", arch, rec)
}

func verifyPulledImageRecord(ctx context.Context, pin ImagePinResult, hostName, arch string, rec api.ImageRecord) (string, error) {
	wantArch := strings.TrimSpace(arch)
	gotArch := strings.TrimSpace(rec.Arch)
	if wantArch != "" && gotArch != wantArch {
		return "", imageDigestMismatchError(pin.Ref, hostName, fmt.Sprintf("host returned architecture %q, expected %q", gotArch, wantArch))
	}
	if wantArch == "" {
		wantArch = gotArch
	}
	gotDigest := strings.TrimSpace(rec.Digest)
	if pin.Digest != "" && !strings.EqualFold(gotDigest, pin.Digest) {
		if gotDigest == "" {
			return "", imageDigestMismatchError(pin.Ref, hostName, "host did not return a digest, expected pinned "+pin.Digest)
		}
		return "", imageDigestMismatchError(pin.Ref, hostName, fmt.Sprintf("host returned digest %s, expected pinned %s", gotDigest, pin.Digest))
	}
	wantPlat, err := expectedPlatformDigest(ctx, pin, hostName, wantArch)
	if err != nil {
		return "", err
	}
	gotPlat := strings.TrimSpace(rec.PlatformDigest)
	if wantPlat != "" && !strings.EqualFold(gotPlat, wantPlat) {
		return "", imageDigestMismatchError(pin.Ref, hostName, fmt.Sprintf("host returned platform digest %s, expected %s", gotPlat, wantPlat))
	}
	if wantPlat != "" {
		return wantPlat, nil
	}
	return gotPlat, nil
}

func expectedPlatformDigest(ctx context.Context, pin ImagePinResult, hostName, arch string) (string, error) {
	if pin.IsDefault {
		if arch == "" {
			return "", nil
		}
		dp, err := image.DefaultForArch(arch)
		if err != nil {
			return "", clientImageError(err)
		}
		return dp.PlatformDigest, nil
	}
	if d := strings.TrimSpace(pin.PlatformDigest); d != "" {
		return d, nil
	}
	if arch != "" {
		if p, ok := pin.Entry.Platform(arch); ok && strings.TrimSpace(p.Digest) != "" {
			return strings.TrimSpace(p.Digest), nil
		}
	}
	if strings.HasPrefix(strings.TrimSpace(pin.Ref), "sha256:") {
		return strings.TrimSpace(pin.Digest), nil
	}
	isIdx, plats, err := imageResolveDigestPlatformsFunc(ctx, pin.Ref, pin.Digest)
	if err != nil {
		return "", clientImageError(err)
	}
	if !isIdx {
		return strings.TrimSpace(pin.Digest), nil
	}
	if arch == "" {
		return "", imageDigestMismatchError(pin.Ref, hostName, "host did not report an architecture for index image")
	}
	platDigest := strings.TrimSpace(plats[arch])
	if platDigest == "" {
		return "", imageDigestMismatchError(pin.Ref, hostName, fmt.Sprintf("pinned index %s has no linux/%s manifest", pin.Digest, arch))
	}
	return platDigest, nil
}

// PrepareSessionImage pins and verifies ref on the laptop for c's host, and
// ensures the host has that exact pinned digest stored with matching root hash
// when the host advertises the "images" feature.
func (c *Conn) PrepareSessionImage(ctx context.Context, settings Settings, ref string) (ImagePinResult, error) {
	st := c.storeFor(ctx)
	ctx = WithStore(ctx, st)
	canonical, pinnedDefault, isDefault := image.ResolveDefault(ref)
	if isDefault {
		arch, err := c.cachedHostArch(ctx)
		if err != nil {
			return ImagePinResult{}, err
		}
		return defaultPinResult(canonical, pinnedDefault, arch), nil
	}
	_, policyHash, err := validateImagePolicy(st, settings)
	if err != nil {
		return ImagePinResult{}, err
	}
	arch, err := c.cachedHostArch(ctx)
	if err != nil {
		return ImagePinResult{}, err
	}
	pin, err := EnsurePinnedImageForStart(ctx, settings, ref, c.Host.Name, arch)
	if err != nil {
		return ImagePinResult{}, err
	}
	if pin.Entry.HostID != "" {
		if c.HasFeature("images") {
			imgs, err := c.Images(ctx)
			if err != nil {
				return ImagePinResult{}, err
			}
			if !hostHasImageDigest(imgs, pin.Digest) {
				return ImagePinResult{}, savedImageGoneError(st.ImagesLockPath(), pin.Ref, c.Host.Name)
			}
		}
		c.rememberVerifiedImage(pin.Ref, policyHash)
		c.rememberVerifiedImage(pin.Digest, policyHash)
		return pin, nil
	}
	if pin.IsDefault || pin.Digest == "" {
		return pin, nil
	}
	if !c.HasFeature("images") {
		c.rememberVerifiedImage(pin.HostImageArg(), policyHash)
		return pin, nil
	}
	expectedRoot := ""
	if p, ok := pin.Entry.Platform(arch); ok {
		expectedRoot = p.RootHash
	}
	rec, err := c.PullImage(ctx, api.ImagePullArgs{
		Ref:              pin.Ref,
		Digest:           pin.Digest,
		Arch:             arch,
		ExpectedRootHash: expectedRoot,
	})
	if err != nil {
		return ImagePinResult{}, err
	}
	verifiedPlat, err := verifyPulledImageRecord(ctx, pin, c.Host.Name, arch, rec)
	if err != nil {
		return ImagePinResult{}, err
	}
	pin.PlatformDigest = verifiedPlat
	verifiedRec := rec
	verifiedRec.PlatformDigest = verifiedPlat
	if arch != "" {
		verifiedRec.Arch = arch
	}
	if err := st.RecordImageConversion(pin, c.Host.Name, verifiedRec); err != nil {
		return ImagePinResult{}, err
	}
	c.rememberVerifiedImage(pin.Digest, policyHash)
	c.rememberVerifiedImage(pin.PlatformDigest, policyHash)
	return pin, nil
}

func (c *Conn) ensureSessionImage(ctx context.Context, a NewArgs) (NewArgs, error) {
	if a.In != "" {
		return a, nil
	}
	lvl := strings.ToLower(strings.TrimSpace(a.Wall))
	if lvl == "" || lvl == "none" || lvl == "plain" {
		return a, nil
	}
	rawImg := strings.TrimSpace(a.Image)
	if rawImg == "" || rawImg == image.DefaultName {
		return a, nil
	}
	st := c.storeFor(ctx)
	ctx = WithStore(ctx, st)
	settings, err := st.LoadSettingsStrict()
	if err != nil {
		return a, err
	}
	_, policyHash, err := validateImagePolicy(st, settings)
	if err != nil {
		return a, err
	}
	if c.hasVerifiedImage(rawImg, policyHash) {
		return a, nil
	}
	pin, err := c.PrepareSessionImage(ctx, settings, rawImg)
	if err != nil {
		return a, err
	}
	pin.ApplyToNewArgs(&a)
	return a, nil
}

func (c *Conn) cachedHostArch(ctx context.Context) (string, error) {
	c.mu.Lock()
	arch := c.hostArch
	c.mu.Unlock()
	if arch != "" {
		return arch, nil
	}
	if c.Host.Prepared != nil && strings.TrimSpace(c.Host.Prepared.Arch) != "" {
		arch = strings.TrimSpace(c.Host.Prepared.Arch)
	} else if c.HasFeature("images") {
		info, err := c.Doctor(ctx)
		if err != nil {
			return "", err
		}
		arch = strings.TrimSpace(info.Arch)
	}
	if arch != "" {
		c.mu.Lock()
		c.hostArch = arch
		c.mu.Unlock()
	}
	return arch, nil
}

func (c *Conn) rememberVerifiedImage(key, policyHash string) {
	if key == "" {
		return
	}
	c.mu.Lock()
	if c.verifiedImages == nil {
		c.verifiedImages = make(map[string]string)
	}
	c.verifiedImages[key] = policyHash
	c.mu.Unlock()
}

func (c *Conn) forgetVerifiedImages(keys ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.verifiedImages == nil {
		return
	}
	for _, k := range keys {
		if k != "" {
			delete(c.verifiedImages, k)
		}
	}
}

func (c *Conn) hasVerifiedImage(key, policyHash string) bool {
	if key == "" {
		return false
	}
	c.mu.Lock()
	got, ok := c.verifiedImages[key]
	c.mu.Unlock()
	return ok && got == policyHash
}

// RecordImageConversion records a host's conversion root hash in s's
// images.lock, or returns digest_mismatch / image_root_mismatch if it differs
// from the laptop's pin or an earlier host.
func (s *Store) RecordImageConversion(pin ImagePinResult, hostName string, rec api.ImageRecord) error {
	if pin.IsDefault {
		return nil
	}
	platDigest := strings.TrimSpace(rec.PlatformDigest)
	if want := strings.TrimSpace(pin.PlatformDigest); want != "" {
		if platDigest != "" && !strings.EqualFold(platDigest, want) {
			return imageDigestMismatchError(pin.Ref, hostName, fmt.Sprintf("host returned platform digest %s, expected %s", platDigest, want))
		}
		platDigest = want
	}
	err := image.RecordPlatform(s.ImagesLockPath(), pin.Ref, pin.Digest, image.LockPlatform{
		Arch:       strings.TrimSpace(rec.Arch),
		Digest:     platDigest,
		RootHash:   rec.RootHash,
		DataBlocks: rec.DataBlocks,
		RootFrom:   hostName,
	})
	return clientImageError(err)
}

// RecordImageConversion records a host's conversion root hash in the default
// Store's images.lock.
func RecordImageConversion(pin ImagePinResult, hostName string, rec api.ImageRecord) error {
	return DefaultStore().RecordImageConversion(pin, hostName, rec)
}

func imageDigestMismatchError(ref, hostName, detail string) *UserError {
	label := strings.TrimSpace(ref)
	if label == "" {
		label = "the image"
	}
	refArg := "<ref>"
	if cleanRef := CleanLine(strings.TrimSpace(ref)); cleanRef != "" {
		refArg = ShellQuote(cleanRef)
	}
	hostArg := "<host>"
	if cleanHost := CleanLine(strings.TrimSpace(hostName)); cleanHost != "" {
		hostArg = ShellQuote(cleanHost)
	}
	return &UserError{
		Msg:  fmt.Sprintf("%s does not match its pinned digest: %s", label, detail),
		Hint: fmt.Sprintf("%s image pull %s %s", brand.Name, refArg, hostArg),
		Code: image.CodeDigest,
		Kind: HostKind(image.CodeDigest),
	}
}

func clientImageError(err error) error {
	if err == nil {
		return nil
	}
	if ie, ok := image.AsError(err); ok {
		return &UserError{
			Msg:  ie.Message,
			Hint: ie.Hint,
			Code: ie.Code,
			Kind: HostKind(ie.Code),
		}
	}
	return err
}
