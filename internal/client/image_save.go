package client

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/image"
)

func (c *Conn) needImageSave() error {
	return c.requireFeature(api.FeatureImageSave, "to save images", "wall_helper_old")
}

// SaveImage streams a running microvm sandbox's root filesystem through the
// host's converter jail, scans it for secrets/sentinels/decoys, and stages the
// image under images/incoming/ for review before image.keep or image.drop
// (isolation spec 21.3).
func (c *Conn) SaveImage(ctx context.Context, args api.ImageSaveArgs) (api.ImageSaveResult, error) {
	if err := c.needImageSave(); err != nil {
		return api.ImageSaveResult{}, err
	}
	if err := c.requireSecretGrantCtx(ctx, args.Secrets); err != nil {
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
// hostName under s's images.lock, returning image_exists or image_elsewhere on
// conflict.
func (s *Store) CheckSavedImageRef(ref, hostName string, replace bool) error {
	return clientImageError(image.CheckSavedRefAvailable(s.ImagesLockPath(), ref, hostName, replace))
}

// CheckSavedImageRef checks before streaming whether ref can be saved on
// hostName in the default Store, returning image_exists or image_elsewhere on
// conflict.
func CheckSavedImageRef(ref, hostName string, replace bool) error {
	return DefaultStore().CheckSavedImageRef(ref, hostName, replace)
}

// PinSavedImage records a saved host-local image in s's images.lock scoped to
// hostName via host_id (isolation spec 14.9.5, 21.3 step 10).
func (s *Store) PinSavedImage(ref, hostName string, rec api.ImageRecord, replace bool) error {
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
	_, err := image.PinSaved(s.ImagesLockPath(), ref, digest, hostName, plat, replace)
	return clientImageError(err)
}

// PinSavedImage records a saved host-local image in the default Store's
// images.lock.
func PinSavedImage(ref, hostName string, rec api.ImageRecord, replace bool) error {
	return DefaultStore().PinSavedImage(ref, hostName, rec, replace)
}

// UnpinSavedImage drops any saved-image pin in s's images.lock that belongs to
// hostName and matches rec's digest. Pins for pulled OCI images and pins saved
// on other hosts are kept untouched.
func (s *Store) UnpinSavedImage(hostName string, rec api.ImageRecord) ([]string, error) {
	dropped, err := image.UnpinSaved(s.ImagesLockPath(), hostName, rec.PlatformDigest, rec.Digest)
	return dropped, clientImageError(err)
}

// UnpinSavedImage drops any saved-image pin in the default Store's images.lock
// that belongs to hostName and matches rec's digest.
func UnpinSavedImage(hostName string, rec api.ImageRecord) ([]string, error) {
	return DefaultStore().UnpinSavedImage(hostName, rec)
}

// ResolvePinnedImageForHost checks s's images.lock for ref when starting a
// session on hostName. A host-saved image made on another host fails with
// image_elsewhere; a saved image made on hostName returns its pinned digest and
// expected dm-verity root hash.
func (s *Store) ResolvePinnedImageForHost(ref, hostName string) (digest, rootHash string, err error) {
	_, digest, rootHash, _, err = s.resolvePinnedSavedImage(ref, hostName)
	return digest, rootHash, err
}

// ResolvePinnedImageForHost checks the default Store's images.lock for ref when
// starting a session on hostName.
func ResolvePinnedImageForHost(ref, hostName string) (digest, rootHash string, err error) {
	return DefaultStore().ResolvePinnedImageForHost(ref, hostName)
}

func (s *Store) resolvePinnedSavedImage(ref, hostName string) (savedRef, digest, rootHash string, ok bool, err error) {
	q := strings.TrimSpace(ref)
	if q == "" || q == "default" || strings.TrimSpace(hostName) == "" {
		return "", "", "", false, nil
	}
	lf, lerr := image.LoadLock(s.ImagesLockPath())
	if lerr != nil {
		return "", "", "", false, clientImageError(lerr)
	}
	entry, found := lf.Find(q)
	if !found {
		for _, e := range lf.Images {
			if e.HostID != "" && strings.EqualFold(e.Digest, q) {
				entry, found = e, true
				break
			}
		}
	}
	if !found || entry.HostID == "" {
		return "", "", "", false, nil
	}
	if entry.HostID != hostName {
		return "", "", "", false, clientImageError(image.ElsewhereError(entry.Ref, entry.HostID))
	}
	if len(entry.Platforms) == 1 {
		rootHash = entry.Platforms[0].RootHash
	}
	return entry.Ref, entry.Digest, rootHash, true, nil
}

func (c *Conn) withPinnedImage(ctx context.Context, a NewArgs) (NewArgs, string, error) {
	if a.In != "" || strings.TrimSpace(a.Image) == "" {
		return a, "", nil
	}
	savedRef, digest, rootHash, ok, err := storeFromContext(ctx).resolvePinnedSavedImage(a.Image, c.Host.Name)
	if err != nil {
		return a, "", err
	}
	if !ok {
		return a, "", nil
	}
	if a.ImageDigest == "" {
		a.ImageDigest = digest
	}
	if a.ImageRootHash == "" {
		a.ImageRootHash = rootHash
	}
	return a, savedRef, nil
}

func savedImageGoneError(lockPath, ref, hostName string) *UserError {
	cleanRef := CleanLine(strings.TrimSpace(ref))
	if cleanRef == "" {
		cleanRef = "the image"
	}
	cleanHost := CleanLine(strings.TrimSpace(hostName))
	hostLabel := cleanHost
	hostArg := "<host>"
	if hostLabel == "" {
		hostLabel = "this host"
	} else {
		hostArg = ShellQuote(cleanHost)
	}
	if strings.TrimSpace(lockPath) == "" {
		lockPath = ImagesLockPath()
	}
	return &UserError{
		Msg: fmt.Sprintf("saved image %s was removed from %s and cannot be pulled", cleanRef, hostLabel),
		Hint: fmt.Sprintf("Save it again with `%s image save %s/<session> %s --replace`, or drop the pin from %s.",
			brand.Name, hostArg, ShellQuote(cleanRef), lockPath),
		Code: "image_missing",
		Kind: KindFailed,
	}
}

func hostHasImageDigest(imgs []api.ImageRecord, digest string) bool {
	want := strings.TrimSpace(digest)
	if want == "" {
		return false
	}
	for _, img := range imgs {
		if strings.EqualFold(strings.TrimSpace(img.PlatformDigest), want) ||
			strings.EqualFold(strings.TrimSpace(img.Digest), want) {
			return true
		}
	}
	return false
}

func (c *Conn) enrichNewError(ctx context.Context, savedRef string, err error) error {
	err = c.enrichDrainError(err)
	if savedRef == "" || err == nil {
		return err
	}
	var ue *UserError
	if errors.As(err, &ue) && (ue.Code == image.CodeNotFound || ue.Code == "image_missing") {
		return savedImageGoneError(storeFromContext(ctx).ImagesLockPath(), savedRef, c.Host.Name)
	}
	return err
}

// SavedImageIndex holds an in-memory index of host-saved images from
// images.lock so hot UI paths can look up image origins without disk I/O.
type SavedImageIndex struct {
	byRef    map[string]string
	byDigest map[string]string
	byHost   map[string][]string
}

// LoadSavedImageIndexStrict reads images.lock under s once and builds a lookup
// index of host-saved images, returning any lock read or parse error instead
// of swallowing it. A missing images.lock returns an empty index with nil error.
func (s *Store) LoadSavedImageIndexStrict() (SavedImageIndex, error) {
	lf, err := image.LoadLock(s.ImagesLockPath())
	if err != nil {
		return SavedImageIndex{}, clientImageError(err)
	}
	if len(lf.Images) == 0 {
		return SavedImageIndex{}, nil
	}
	idx := SavedImageIndex{
		byRef:    make(map[string]string),
		byDigest: make(map[string]string),
		byHost:   make(map[string][]string),
	}
	for _, entry := range lf.Images {
		if entry.HostID == "" {
			continue
		}
		if entry.Ref != "" {
			if _, exists := idx.byRef[entry.Ref]; !exists {
				idx.byRef[entry.Ref] = entry.HostID
			}
			idx.byHost[entry.HostID] = append(idx.byHost[entry.HostID], entry.Ref)
		}
		if entry.Digest != "" {
			key := strings.ToLower(entry.Digest)
			if _, exists := idx.byDigest[key]; !exists {
				idx.byDigest[key] = entry.HostID
			}
		}
	}
	for host, refs := range idx.byHost {
		slices.Sort(refs)
		idx.byHost[host] = refs
	}
	return idx, nil
}

// LoadSavedImageIndex reads images.lock under s once and builds a lookup index
// of host-saved images. Missing files return an empty index; unreadable or
// corrupt files log a debug warning and return an empty index.
func (s *Store) LoadSavedImageIndex() SavedImageIndex {
	idx, err := s.LoadSavedImageIndexStrict()
	if err != nil {
		DebugLog().Warn("cannot read images.lock; saved image origins unavailable", "path", s.ImagesLockPath(), "err", err)
		return SavedImageIndex{}
	}
	return idx
}

// Origin returns the host name recorded for a host-saved image matching ref or
// digest, or "" if the image is not a saved host-local image.
func (idx SavedImageIndex) Origin(ref, digest string) string {
	if qRef := strings.TrimSpace(ref); qRef != "" {
		if host := idx.byRef[qRef]; host != "" {
			return host
		}
	}
	if qDigest := strings.ToLower(strings.TrimSpace(digest)); qDigest != "" {
		if host := idx.byDigest[qDigest]; host != "" {
			return host
		}
	}
	return ""
}

// OnHost returns the sorted references of host-saved images made on hostName.
func (idx SavedImageIndex) OnHost(hostName string) []string {
	if strings.TrimSpace(hostName) == "" {
		return nil
	}
	return slices.Clone(idx.byHost[hostName])
}

// SavedImageOrigin returns the host name recorded in images.lock for a
// host-saved image matching ref or digest, or "" if the image is not a saved
// host-local image.
func SavedImageOrigin(ref, digest string) string {
	return DefaultStore().LoadSavedImageIndex().Origin(ref, digest)
}

// SavedImagesOnHost returns the sorted references of host-saved images in
// images.lock that were made on hostName.
func SavedImagesOnHost(hostName string) []string {
	return DefaultStore().LoadSavedImageIndex().OnHost(hostName)
}
