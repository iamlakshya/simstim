package image

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

// CheckSavedRefAvailable reports an error when saving ref on hostName would
// collide with an existing images.lock entry (image_exists on the same host
// without replace, or image_elsewhere when ref belongs to another host).
func CheckSavedRefAvailable(path, ref, hostName string, replace bool) error {
	if err := ValidateSaveRef(ref); err != nil {
		return err
	}
	lf, err := LoadLock(path)
	if err != nil {
		return err
	}
	existing, ok := lf.Find(ref)
	if !ok {
		return nil
	}
	return checkSavedConflict(existing, ref, hostName, replace)
}

// PinSaved records a host-saved image in images.lock under an exclusive lock,
// scoped strictly to hostName via host_id (isolation spec 14.9.5, 21.3 step 10).
func PinSaved(path, ref, digest, hostName string, plat LockPlatform, replace bool) (LockEntry, error) {
	if err := ValidateSaveRef(ref); err != nil {
		return LockEntry{}, err
	}
	if _, err := ParseSHA256(digest); err != nil {
		return LockEntry{}, digestMismatch(ref, err.Error(), err)
	}
	unlock, err := lockFile(path+".lock", true)
	if err != nil {
		return LockEntry{}, err
	}
	defer unlock()

	lf, err := LoadLock(path)
	if err != nil {
		return LockEntry{}, err
	}
	if plat.Digest == "" {
		plat.Digest = digest
	}
	if plat.RootFrom == "" {
		plat.RootFrom = hostName
	}
	entry := LockEntry{
		Ref:       ref,
		Digest:    digest,
		PinnedAt:  time.Now().UTC(),
		HostID:    hostName,
		Platforms: []LockPlatform{plat},
	}
	for i := range lf.Images {
		if lf.Images[i].Ref != ref {
			continue
		}
		if err := checkSavedConflict(lf.Images[i], ref, hostName, replace); err != nil {
			return LockEntry{}, err
		}
		lf.Images[i] = entry
		if err := saveLockLocked(path, lf); err != nil {
			return LockEntry{}, err
		}
		return entry, nil
	}
	lf.Images = append(lf.Images, entry)
	if err := saveLockLocked(path, lf); err != nil {
		return LockEntry{}, err
	}
	return entry, nil
}

// UnpinSaved drops every saved-image pin in images.lock whose host_id equals
// hostName and whose digest matches any of digests, under the images.lock
// exclusive lock. Pins for pulled OCI images (empty host_id) and pins saved on
// other hosts are kept untouched. Returns the sorted references dropped.
func UnpinSaved(path, hostName string, digests ...string) ([]string, error) {
	hostName = strings.TrimSpace(hostName)
	if hostName == "" {
		return nil, nil
	}
	want := make([]string, 0, len(digests))
	for _, raw := range digests {
		if d := strings.TrimSpace(raw); d != "" {
			want = append(want, d)
		}
	}
	if len(want) == 0 {
		return nil, nil
	}

	unlock, err := lockFile(path+".lock", true)
	if err != nil {
		return nil, err
	}
	defer unlock()

	lf, err := LoadLock(path)
	if err != nil {
		return nil, err
	}
	if len(lf.Images) == 0 {
		return nil, nil
	}
	kept := make([]LockEntry, 0, len(lf.Images))
	var dropped []string
	for _, entry := range lf.Images {
		if entry.HostID != "" && entry.HostID == hostName && lockEntryMatchesDigests(entry, want) {
			dropped = append(dropped, entry.Ref)
			continue
		}
		kept = append(kept, entry)
	}
	if len(dropped) == 0 {
		return nil, nil
	}
	lf.Images = kept
	if err := saveLockLocked(path, lf); err != nil {
		return nil, err
	}
	slices.Sort(dropped)
	return dropped, nil
}

func lockEntryMatchesDigests(entry LockEntry, digests []string) bool {
	for _, want := range digests {
		if strings.EqualFold(entry.Digest, want) {
			return true
		}
		for _, p := range entry.Platforms {
			if strings.EqualFold(p.Digest, want) {
				return true
			}
		}
	}
	return false
}

func checkSavedConflict(existing LockEntry, ref, hostName string, replace bool) error {
	if existing.HostID != "" && existing.HostID != hostName {
		return &Error{
			Code:    CodeElsewhere,
			Message: fmt.Sprintf("%s was made on %s, so only %s can use it", ref, existing.HostID, existing.HostID),
			Hint:    fmt.Sprintf("Pick another name, or run `%s image save` on %s.", brand.Name, existing.HostID),
		}
	}
	if !replace {
		label := hostName
		if label == "" {
			label = "this host"
		}
		return &Error{
			Code:    CodeExists,
			Message: fmt.Sprintf("%s already has an image named %s", label, ref),
			Hint:    "Add --replace, or pick another name.",
		}
	}
	return nil
}

// ElsewhereError returns the spec 21.3 image_elsewhere error when a caller
// attempts to use a host-saved image on another host.
func ElsewhereError(ref, originHost string) *Error {
	return &Error{
		Code:    CodeElsewhere,
		Message: fmt.Sprintf("%s was made on %s, so only %s can use it", ref, originHost, originHost),
		Hint:    fmt.Sprintf("%s new %s --image %s, or build a template on your laptop", brand.Name, originHost, ref),
	}
}
