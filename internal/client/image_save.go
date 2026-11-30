package client

import (
	"context"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/image"
)

func (c *Conn) needImageSave() error {
	if c.HasFeature(api.FeatureImageSave) {
		return nil
	}
	return &UserError{
		Msg:  "the helper on " + c.Host.Name + " is too old to save images",
		Hint: brand.Name + " host add " + c.Host.Name + " (updates the helper)",
		Code: "wall_helper_old",
	}
}

// SaveImage streams a running microvm sandbox's root filesystem through the
// host's converter jail, scans it for secrets/sentinels/decoys, and stages the
// image under images/incoming/ for review before image.keep or image.drop
// (isolation spec 21.3).
func (c *Conn) SaveImage(ctx context.Context, args api.ImageSaveArgs) (api.ImageSaveResult, error) {
	if err := c.needImageSave(); err != nil {
		return api.ImageSaveResult{}, err
	}
	var out api.ImageSaveResult
	err := c.Call(ctx, api.OpImageSave, args, &out)
	return out, err
}

// KeepSavedImage promotes a staged image save into the host's store and returns
// its stored record with rootfs.img SHA-256 digest and dm-verity root hash.
func (c *Conn) KeepSavedImage(ctx context.Context, sessionID, saveID string) (api.ImageRecord, error) {
	if err := c.needImageSave(); err != nil {
		return api.ImageRecord{}, err
	}
	var out api.ImageRecord
	err := c.Call(ctx, api.OpImageKeep, api.ImageKeepArgs{ID: sessionID, SaveID: saveID}, &out)
	return out, err
}

// DropSavedImage deletes an unkept staged image save from the host.
func (c *Conn) DropSavedImage(ctx context.Context, sessionID, saveID string) error {
	if err := c.needImageSave(); err != nil {
		return err
	}
	return c.Call(ctx, api.OpImageDrop, api.ImageDropArgs{ID: sessionID, SaveID: saveID}, nil)
}

// CheckSavedImageRef checks before streaming whether ref can be saved on
// hostName, returning image_exists or image_elsewhere on conflict.
func CheckSavedImageRef(ref, hostName string, replace bool) error {
	return clientImageError(image.CheckSavedRefAvailable(ImagesLockPath(), ref, hostName, replace))
}

// PinSavedImage records a saved host-local image in images.lock scoped to
// hostName via host_id (isolation spec 14.9.5, 21.3 step 10).
func PinSavedImage(ref, hostName string, rec api.ImageRecord, replace bool) error {
	digest := rec.PlatformDigest
	if digest == "" {
		digest = rec.Digest
	}
	plat := image.LockPlatform{
		Arch:       rec.Arch,
		Digest:     digest,
		RootHash:   rec.RootHash,
		DataBlocks: rec.DataBlocks,
		RootFrom:   hostName,
	}
	_, err := image.PinSaved(ImagesLockPath(), ref, digest, hostName, plat, replace)
	return clientImageError(err)
}

// ResolvePinnedImageForHost checks images.lock for ref when starting a session
// on hostName. A host-saved image made on another host fails with
// image_elsewhere; a saved image made on hostName returns its pinned digest and
// expected dm-verity root hash.
func ResolvePinnedImageForHost(ref, hostName string) (digest, rootHash string, err error) {
	q := strings.TrimSpace(ref)
	if q == "" || q == "default" || strings.TrimSpace(hostName) == "" {
		return "", "", nil
	}
	lf, lerr := image.LoadLock(ImagesLockPath())
	if lerr != nil {
		return "", "", clientImageError(lerr)
	}
	entry, ok := lf.Find(q)
	if !ok {
		for _, e := range lf.Images {
			if e.HostID != "" && strings.EqualFold(e.Digest, q) {
				entry, ok = e, true
				break
			}
		}
	}
	if !ok || entry.HostID == "" {
		return "", "", nil
	}
	if entry.HostID != hostName {
		return "", "", clientImageError(image.ElsewhereError(entry.Ref, entry.HostID))
	}
	if len(entry.Platforms) == 1 {
		rootHash = entry.Platforms[0].RootHash
	}
	return entry.Digest, rootHash, nil
}

func (c *Conn) withPinnedImage(a NewArgs) (NewArgs, error) {
	if strings.TrimSpace(a.Image) == "" {
		return a, nil
	}
	digest, rootHash, err := ResolvePinnedImageForHost(a.Image, c.Host.Name)
	if err != nil {
		return a, err
	}
	if a.ImageDigest == "" {
		a.ImageDigest = digest
	}
	if a.ImageRootHash == "" {
		a.ImageRootHash = rootHash
	}
	return a, nil
}

// SavedImageOrigin returns the host name recorded in images.lock for a
// host-saved image matching ref or digest, or "" if the image is not a saved
// host-local image.
func SavedImageOrigin(ref, digest string) string {
	lf, err := image.LoadLock(ImagesLockPath())
	if err != nil {
		return ""
	}
	qRef := strings.TrimSpace(ref)
	qDigest := strings.TrimSpace(digest)
	for _, entry := range lf.Images {
		if entry.HostID == "" {
			continue
		}
		if qRef != "" && entry.Ref == qRef {
			return entry.HostID
		}
		if qDigest != "" && strings.EqualFold(entry.Digest, qDigest) {
			return entry.HostID
		}
	}
	return ""
}

// SavedImagesOnHost returns the sorted references of host-saved images in
// images.lock that were made on hostName.
func SavedImagesOnHost(hostName string) []string {
	if strings.TrimSpace(hostName) == "" {
		return nil
	}
	lf, err := image.LoadLock(ImagesLockPath())
	if err != nil {
		return nil
	}
	var out []string
	for _, entry := range lf.Images {
		if entry.HostID == hostName && entry.Ref != "" {
			out = append(out, entry.Ref)
		}
	}
	slices.Sort(out)
	return out
}
