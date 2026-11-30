package image

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/brand"
)

// LockVersion is the schema version written to images.lock (spec 20.8).
const LockVersion = 1

// LockFile holds laptop-side image pins (images.lock, spec 20.8).
type LockFile struct {
	Version int         `toml:"version"`
	Images  []LockEntry `toml:"image"`
}

// LockEntry pins one image reference to its manifest or index digest.
type LockEntry struct {
	Ref       string         `toml:"ref"`
	Digest    string         `toml:"digest"`
	PinnedAt  time.Time      `toml:"pinned_at"`
	SignedBy  string         `toml:"signed_by,omitempty"`
	Policy    string         `toml:"policy,omitempty"`
	HostID    string         `toml:"host_id,omitempty"`
	Platforms []LockPlatform `toml:"platform,omitempty"`
}

// LockPlatform records one architecture's platform digest and first conversion's
// dm-verity check value (root_hash + data_blocks).
type LockPlatform struct {
	Arch       string `toml:"arch"`
	Digest     string `toml:"digest"`
	RootHash   string `toml:"root_hash,omitempty"`
	DataBlocks uint64 `toml:"data_blocks,omitempty"`
	RootFrom   string `toml:"root_from,omitempty"`
	SignedBy   string `toml:"signed_by,omitempty"`
	Policy     string `toml:"policy,omitempty"`
}

// LoadLock reads images.lock from path, returning an empty version-1 lock file
// when path does not exist.
func LoadLock(path string) (LockFile, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return LockFile{Version: LockVersion}, nil
	}
	if err != nil {
		return LockFile{}, fmt.Errorf("read images.lock: %w", err)
	}
	var lf LockFile
	if err := toml.Unmarshal(b, &lf); err != nil {
		var de *toml.DecodeError
		if errors.As(err, &de) {
			if line, col := de.Position(); line > 0 {
				return LockFile{}, fmt.Errorf("decode images.lock at line %d, column %d: %s", line, col, strings.TrimPrefix(de.Error(), "toml: "))
			}
		}
		return LockFile{}, fmt.Errorf("decode images.lock: %w", err)
	}
	if lf.Version == 0 {
		lf.Version = LockVersion
	}
	return lf, nil
}

// LockSignature describes a verified Sigstore image policy result to record in
// images.lock (spec 20.8). When Arch is empty the signature covers the pinned
// index or manifest digest (all platforms); when Arch is non-empty it covers
// only that architecture's platform manifest.
type LockSignature struct {
	Arch           string
	PlatformDigest string
	SignedBy       string
	Policy         string
}

// Find returns the entry for ref, if pinned.
func (lf LockFile) Find(ref string) (LockEntry, bool) {
	for _, e := range lf.Images {
		if e.Ref == ref {
			return e, true
		}
	}
	return LockEntry{}, false
}

// FindByDigest returns the first entry pinned to digest (matching either the
// top-level digest or any recorded platform digest).
func (lf LockFile) FindByDigest(digest string) (LockEntry, bool) {
	want := strings.TrimSpace(digest)
	if want == "" {
		return LockEntry{}, false
	}
	for _, e := range lf.Images {
		if strings.EqualFold(e.Digest, want) {
			return e, true
		}
		for _, p := range e.Platforms {
			if strings.EqualFold(p.Digest, want) {
				return e, true
			}
		}
	}
	return LockEntry{}, false
}

// Platform returns the recorded platform entry for arch, if present.
func (e LockEntry) Platform(arch string) (LockPlatform, bool) {
	for _, p := range e.Platforms {
		if p.Arch == arch {
			return p, true
		}
	}
	return LockPlatform{}, false
}

// SatisfiesPolicy reports whether e already records a verified signature under
// policyHash and identity covering arch (spec 20.8). An index-level signature
// covers every architecture; a platform-level signature covers only its arch.
func (e LockEntry) SatisfiesPolicy(arch, identity, policyHash string) bool {
	if identity == "" || policyHash == "" {
		return false
	}
	if e.Policy == policyHash && e.SignedBy == identity {
		return true
	}
	if arch != "" {
		if p, ok := e.Platform(arch); ok && p.Policy == policyHash && p.SignedBy == identity {
			return true
		}
	}
	return false
}

// Pin records ref -> digest in images.lock under an exclusive lock. If ref is
// already pinned to another digest and update is false, Pin returns an
// image_moved error without modifying the file (spec 20.8).
func Pin(path, ref, digest, host string, update bool) (entry LockEntry, created bool, prevDigest string, err error) {
	return PinWithSignature(path, ref, digest, host, update, nil)
}

// PinWithSignature atomically pins ref -> digest and records an optional
// verified signature under one exclusive lock on images.lock.
func PinWithSignature(path, ref, digest, host string, update bool, sig *LockSignature) (entry LockEntry, created bool, prevDigest string, err error) {
	if _, err := ParseSHA256(digest); err != nil {
		return LockEntry{}, false, "", digestMismatch(ref, err.Error(), err)
	}
	unlock, err := lockFile(path+".lock", true)
	if err != nil {
		return LockEntry{}, false, "", err
	}
	defer unlock()

	lf, err := LoadLock(path)
	if err != nil {
		return LockEntry{}, false, "", err
	}
	now := time.Now().UTC()
	for i := range lf.Images {
		if lf.Images[i].Ref != ref {
			continue
		}
		if lf.Images[i].Digest == digest {
			if sig != nil {
				applyLockSignature(&lf.Images[i], *sig)
				if err := saveLockLocked(path, lf); err != nil {
					return LockEntry{}, false, "", err
				}
			}
			return lf.Images[i], false, "", nil
		}
		if !update {
			return LockEntry{}, false, lf.Images[i].Digest, MovedError(ref, digest, lf.Images[i].Digest, host)
		}
		prevDigest = lf.Images[i].Digest
		lf.Images[i].Digest = digest
		lf.Images[i].PinnedAt = now
		lf.Images[i].SignedBy = ""
		lf.Images[i].Policy = ""
		lf.Images[i].Platforms = nil
		if sig != nil {
			applyLockSignature(&lf.Images[i], *sig)
		}
		if err := saveLockLocked(path, lf); err != nil {
			return LockEntry{}, false, "", err
		}
		return lf.Images[i], false, prevDigest, nil
	}

	entry = LockEntry{
		Ref:      ref,
		Digest:   digest,
		PinnedAt: now,
	}
	if sig != nil {
		applyLockSignature(&entry, *sig)
	}
	lf.Images = append(lf.Images, entry)
	if err := saveLockLocked(path, lf); err != nil {
		return LockEntry{}, false, "", err
	}
	return entry, true, "", nil
}

// MovedError returns the spec 20.8 image_moved error for a tag whose registry
// digest differs from the pinned digest in images.lock.
func MovedError(ref, newDigest, pinnedDigest, host string) *Error {
	h := host
	if h == "" {
		h = "<host>"
	}
	return &Error{
		Code: CodeMoved,
		Message: fmt.Sprintf("%s now points at %s, and images.lock pins %s",
			ref, shortDigest(newDigest), shortDigest(pinnedDigest)),
		Hint: fmt.Sprintf("%s image pull %s %s --update (after you check the new image)", brand.Name, ref, h),
	}
}

// RecordSignature records a verified signature on an already-pinned entry under
// an exclusive lock without altering its pinned digest.
func RecordSignature(path, ref, digest string, sig LockSignature) (LockEntry, error) {
	unlock, err := lockFile(path+".lock", true)
	if err != nil {
		return LockEntry{}, err
	}
	defer unlock()

	lf, err := LoadLock(path)
	if err != nil {
		return LockEntry{}, err
	}
	for i := range lf.Images {
		if lf.Images[i].Ref != ref || lf.Images[i].Digest != digest {
			continue
		}
		applyLockSignature(&lf.Images[i], sig)
		if err := saveLockLocked(path, lf); err != nil {
			return LockEntry{}, err
		}
		return lf.Images[i], nil
	}
	return LockEntry{}, nil
}

func applyLockSignature(entry *LockEntry, sig LockSignature) {
	if sig.SignedBy == "" || sig.Policy == "" {
		return
	}
	if sig.Arch == "" {
		entry.SignedBy = sig.SignedBy
		entry.Policy = sig.Policy
		return
	}
	for j := range entry.Platforms {
		if entry.Platforms[j].Arch == sig.Arch {
			entry.Platforms[j].SignedBy = sig.SignedBy
			entry.Platforms[j].Policy = sig.Policy
			if entry.Platforms[j].Digest == "" && sig.PlatformDigest != "" {
				entry.Platforms[j].Digest = sig.PlatformDigest
			}
			return
		}
	}
	entry.Platforms = append(entry.Platforms, LockPlatform{
		Arch:     sig.Arch,
		Digest:   sig.PlatformDigest,
		SignedBy: sig.SignedBy,
		Policy:   sig.Policy,
	})
}

// RecordPlatform saves a platform's conversion root_hash and data_blocks on its
// first conversion, or verifies that a later conversion matches the recorded
// check value (spec 20.2 step 6 & spec 20.8).
func RecordPlatform(path, ref, digest string, plat LockPlatform) error {
	unlock, err := lockFile(path+".lock", true)
	if err != nil {
		return err
	}
	defer unlock()

	lf, err := LoadLock(path)
	if err != nil {
		return err
	}
	for i := range lf.Images {
		if lf.Images[i].Ref != ref || lf.Images[i].Digest != digest {
			continue
		}
		for j := range lf.Images[i].Platforms {
			cur := &lf.Images[i].Platforms[j]
			if cur.Arch != plat.Arch {
				continue
			}
			if cur.Digest != "" && plat.Digest != "" && !strings.EqualFold(cur.Digest, plat.Digest) {
				return digestMismatch(ref, fmt.Sprintf("platform %s has digest %s, images.lock pins %s", plat.Arch, shortDigest(plat.Digest), shortDigest(cur.Digest)), nil)
			}
			if cur.RootHash != "" && plat.RootHash != "" && !strings.EqualFold(cur.RootHash, plat.RootHash) {
				return rootMismatchLock(ref, plat.RootHash, cur.RootHash)
			}
			if cur.RootHash == "" {
				cur.RootHash = plat.RootHash
				cur.DataBlocks = plat.DataBlocks
				cur.RootFrom = plat.RootFrom
			}
			if cur.Digest == "" {
				cur.Digest = plat.Digest
			}
			return saveLockLocked(path, lf)
		}
		lf.Images[i].Platforms = append(lf.Images[i].Platforms, plat)
		return saveLockLocked(path, lf)
	}
	return nil
}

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

func saveLockLocked(path string, lf LockFile) error {
	if lf.Version == 0 {
		lf.Version = LockVersion
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create images.lock folder: %w", err)
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "# Written by %s. Each image that sandboxes may boot, pinned by digest.\n", brand.Name)
	if err := toml.NewEncoder(&buf).Encode(lf); err != nil {
		return fmt.Errorf("encode images.lock: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".images-*.lock")
	if err != nil {
		return fmt.Errorf("create temporary images.lock: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write images.lock: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync images.lock: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close images.lock: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("install images.lock: %w", err)
	}
	return nil
}
