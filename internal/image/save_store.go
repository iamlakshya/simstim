package image

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// KeepSaved promotes images/incoming/<saveID> into the content-addressed image
// store under its rootfs.img SHA-256 digest and returns the installed record
// and saved metadata (isolation spec 21.3 step 9).
func (s *Store) KeepSaved(saveID string) (api.ImageRecord, SaveMeta, error) {
	stageDir, err := s.IncomingDir(saveID)
	if err != nil {
		return api.ImageRecord{}, SaveMeta{}, err
	}
	raw, err := os.ReadFile(filepath.Join(stageDir, "save.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return api.ImageRecord{}, SaveMeta{}, &Error{
				Code:    CodeNotFound,
				Message: fmt.Sprintf("staged image save %q was not found or expired", saveID),
				Hint:    "Run `" + brand.Name + " image save` again.",
			}
		}
		return api.ImageRecord{}, SaveMeta{}, fmt.Errorf("read staged save metadata: %w", err)
	}
	var meta SaveMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return api.ImageRecord{}, SaveMeta{}, fmt.Errorf("decode staged save metadata: %w", err)
	}
	hexDigest, err := ParseSHA256(meta.Digest)
	if err != nil {
		return api.ImageRecord{}, SaveMeta{}, digestMismatch(meta.Ref, err.Error(), err)
	}

	stagedImg := filepath.Join(stageDir, "rootfs.img")
	f, err := os.Open(stagedImg)
	if err != nil {
		return api.ImageRecord{}, SaveMeta{}, fmt.Errorf("open staged rootfs.img: %w", err)
	}
	gotRoot, gotBlocks, gotSize, ierr := InspectExt4Verity(f)
	gotSHA, herr := hashFileSHA256(f)
	_ = f.Close()
	if ierr != nil {
		return api.ImageRecord{}, SaveMeta{}, fmt.Errorf("verify staged rootfs.img: %w", ierr)
	}
	if herr != nil {
		return api.ImageRecord{}, SaveMeta{}, herr
	}
	if gotSHA != hexDigest {
		return api.ImageRecord{}, SaveMeta{}, digestMismatch(meta.Ref, fmt.Sprintf("staged image hash %s differs from %s", gotSHA, hexDigest), nil)
	}
	if meta.RootHash != "" && !strings.EqualFold(gotRoot, meta.RootHash) {
		return api.ImageRecord{}, SaveMeta{}, rootMismatch(meta.Ref, gotRoot, meta.RootHash)
	}

	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return api.ImageRecord{}, SaveMeta{}, fmt.Errorf("create image store: %w", err)
	}
	unlock, err := lockFile(s.lockPath(hexDigest), true)
	if err != nil {
		return api.ImageRecord{}, SaveMeta{}, err
	}
	defer unlock()

	imgDir := filepath.Join(s.Dir, hexDigest)
	if err := os.MkdirAll(imgDir, 0o700); err != nil {
		return api.ImageRecord{}, SaveMeta{}, fmt.Errorf("create image folder: %w", err)
	}
	now := s.now()
	if meta.HasRootfs {
		stagedRF := filepath.Join(stageDir, "rootfs")
		if _, serr := os.Lstat(stagedRF); serr == nil {
			//nolint:gosec // G302: temporarily restore dir write bit for cross-parent rename before re-sealing read-only
			_ = os.Chmod(stagedRF, 0o755)
			dstRF := s.RootfsPath(hexDigest)
			if err := installRootfsDir(stagedRF, dstRF); err != nil {
				return api.ImageRecord{}, SaveMeta{}, err
			}
			if err := sealRootfsTop(dstRF); err != nil {
				_ = RemoveTree(dstRF)
				return api.ImageRecord{}, SaveMeta{}, err
			}
			rfRec := RootfsRecord{
				PlatformDigest: meta.Digest,
				RootHash:       gotRoot,
				TarSHA256:      meta.TarSHA256,
				Entries:        meta.RootfsEntries,
				Bytes:          meta.RootfsBytes,
				ExtractedAt:    now,
			}
			if err := s.writeRootfsRecord(hexDigest, rfRec); err != nil {
				return api.ImageRecord{}, SaveMeta{}, err
			}
		}
	}
	if err := os.Rename(stagedImg, s.ImagePath(hexDigest)); err != nil {
		return api.ImageRecord{}, SaveMeta{}, fmt.Errorf("install saved rootfs.img: %w", err)
	}
	rec := api.ImageRecord{
		Ref:            meta.Ref,
		Digest:         meta.Digest,
		PlatformDigest: meta.Digest,
		Arch:           meta.Arch,
		RootHash:       gotRoot,
		DataBlocks:     gotBlocks,
		Size:           gotSize,
		ConvertedAt:    now,
		UsedAt:         now,
		Saved:          true,
	}
	if err := s.writeRecord(hexDigest, rec); err != nil {
		return api.ImageRecord{}, SaveMeta{}, err
	}
	_ = RemoveTree(stageDir)
	return rec, meta, nil
}

// DropSaved deletes a staged image save under images/incoming/<saveID>.
func (s *Store) DropSaved(saveID string) error {
	stageDir, err := s.IncomingDir(saveID)
	if err != nil {
		return err
	}
	return RemoveTree(stageDir)
}

// FindByRef returns the newest stored image whose Ref matches ref (and Arch
// matches arch when arch is non-empty).
func (s *Store) FindByRef(ref, arch string) (api.ImageRecord, string, error) {
	q := strings.TrimSpace(ref)
	if q == "" {
		return api.ImageRecord{}, "", &Error{Code: CodeNotFound, Message: "image reference is empty", Hint: "Pass an image reference or digest."}
	}
	list, err := s.List()
	if err != nil {
		return api.ImageRecord{}, "", err
	}
	var best api.ImageRecord
	found := false
	for _, rec := range list {
		if rec.Ref != q {
			continue
		}
		if arch != "" && rec.Arch != "" && rec.Arch != arch {
			continue
		}
		if !found || rec.ConvertedAt.After(best.ConvertedAt) {
			best = rec
			found = true
		}
	}
	if !found {
		return api.ImageRecord{}, "", &Error{
			Code:    CodeNotFound,
			Message: fmt.Sprintf("image %q is not stored on this host", q),
			Hint:    "Run `" + brand.Name + " image ls <host>` to see stored images, or pull it with `" + brand.Name + " image pull`.",
		}
	}
	hexDigest, err := ParseSHA256(best.PlatformDigest)
	if err != nil {
		return api.ImageRecord{}, "", err
	}
	return best, s.ImagePath(hexDigest), nil
}

// pruneIncoming removes staged image saves under images/incoming/ older than
// pruneKeepArrived (1 hour, spec 14.9.4 & 21.3 step 9).
func (s *Store) pruneIncoming(now time.Time) {
	incDir := filepath.Join(s.Dir, "incoming")
	entries, err := os.ReadDir(incDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		p := filepath.Join(incDir, e.Name())
		fi, serr := os.Stat(p)
		if serr != nil {
			continue
		}
		if now.Sub(fi.ModTime()) >= pruneKeepArrived {
			_ = RemoveTree(p)
		}
	}
}
