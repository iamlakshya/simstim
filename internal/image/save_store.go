package image

import (
	"context"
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

func (s *Store) incomingLockPath(saveID string) string {
	return filepath.Join(s.Dir, "incoming", "."+saveID+".lock")
}

// KeepSaved promotes images/incoming/<saveID> into the content-addressed image
// store under its rootfs.img SHA-256 digest and returns the installed record
// and saved metadata (isolation spec 21.3 step 9).
func (s *Store) KeepSaved(saveID string) (api.ImageRecord, SaveMeta, error) {
	stageDir, err := s.IncomingDir(saveID)
	if err != nil {
		return api.ImageRecord{}, SaveMeta{}, err
	}
	incDir := filepath.Dir(stageDir)
	if _, statErr := os.Stat(incDir); errors.Is(statErr, os.ErrNotExist) {
		return api.ImageRecord{}, SaveMeta{}, savedNotFoundError(saveID)
	}
	// Acquire the per-saveID incoming lock before reading or promoting so
	// pruneIncoming cannot race with KeepSaved.
	incLockPath := s.incomingLockPath(saveID)
	unlockInc, err := lockFile(incLockPath, true)
	if err != nil {
		return api.ImageRecord{}, SaveMeta{}, err
	}
	defer unlockInc()

	meta, hexDigest, gotRoot, gotBlocks, gotSize, err := readAndVerifyStagedSave(stageDir, saveID)
	if err != nil {
		return api.ImageRecord{}, SaveMeta{}, err
	}

	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return api.ImageRecord{}, SaveMeta{}, fmt.Errorf("create image store: %w", err)
	}
	unlock, err := lockFile(s.lockPath(hexDigest), true)
	if err != nil {
		return api.ImageRecord{}, SaveMeta{}, err
	}
	defer unlock()

	rec, err := s.promoteStagedSaveLocked(stageDir, hexDigest, meta, gotRoot, gotBlocks, gotSize)
	if err != nil {
		return api.ImageRecord{}, SaveMeta{}, err
	}
	_ = RemoveTree(stageDir)
	_ = os.Remove(incLockPath)
	return rec, meta, nil
}

func savedNotFoundError(saveID string) *Error {
	return &Error{
		Code:    CodeNotFound,
		Message: fmt.Sprintf("staged image save %q was not found or expired", saveID),
		Hint:    "Run `" + brand.Name + " image save` again.",
	}
}

func readAndVerifyStagedSave(stageDir, saveID string) (meta SaveMeta, hexDigest, gotRoot string, gotBlocks uint64, gotSize int64, err error) {
	raw, err := os.ReadFile(filepath.Join(stageDir, "save.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SaveMeta{}, "", "", 0, 0, savedNotFoundError(saveID)
		}
		return SaveMeta{}, "", "", 0, 0, fmt.Errorf("read staged save metadata: %w", err)
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return SaveMeta{}, "", "", 0, 0, fmt.Errorf("decode staged save metadata: %w", err)
	}
	hexDigest, err = ParseSHA256(meta.Digest)
	if err != nil {
		return SaveMeta{}, "", "", 0, 0, digestMismatch(meta.Ref, err.Error(), err)
	}
	stagedImg := filepath.Join(stageDir, "rootfs.img")
	f, err := os.Open(stagedImg)
	if err != nil {
		return SaveMeta{}, "", "", 0, 0, fmt.Errorf("open staged rootfs.img: %w", err)
	}
	gotRoot, gotBlocks, gotSize, ierr := InspectExt4Verity(f)
	gotSHA, herr := hashFileSHA256(f)
	_ = f.Close()
	if ierr != nil {
		return SaveMeta{}, "", "", 0, 0, fmt.Errorf("verify staged rootfs.img: %w", ierr)
	}
	if herr != nil {
		return SaveMeta{}, "", "", 0, 0, herr
	}
	if gotSHA != hexDigest {
		return SaveMeta{}, "", "", 0, 0, digestMismatch(meta.Ref, fmt.Sprintf("staged image hash %s differs from %s", gotSHA, hexDigest), nil)
	}
	if meta.RootHash != "" && !strings.EqualFold(gotRoot, meta.RootHash) {
		return SaveMeta{}, "", "", 0, 0, rootMismatch(meta.Ref, gotRoot, meta.RootHash)
	}
	return meta, hexDigest, gotRoot, gotBlocks, gotSize, nil
}

func (s *Store) promoteStagedSaveLocked(
	stageDir, hexDigest string,
	meta SaveMeta,
	gotRoot string,
	gotBlocks uint64,
	gotSize int64,
) (api.ImageRecord, error) {
	imgDir := filepath.Join(s.Dir, hexDigest)
	if err := os.MkdirAll(imgDir, 0o700); err != nil {
		return api.ImageRecord{}, fmt.Errorf("create image folder: %w", err)
	}
	stagedImg := filepath.Join(stageDir, "rootfs.img")
	stagedRF := filepath.Join(stageDir, "rootfs")
	dstImg := s.ImagePath(hexDigest)
	dstRF := s.RootfsPath(hexDigest)
	rfRecPath := s.rootfsRecordPath(hexDigest)

	hadImg := pathExists(dstImg)
	hadRF := pathExists(dstRF)
	hadRFRec := pathExists(rfRecPath)
	var movedRF, wroteRFRec, movedImg, committed bool
	defer func() {
		if committed {
			return
		}
		if movedImg && !hadImg {
			if os.Rename(dstImg, stagedImg) != nil {
				_ = os.Remove(dstImg)
			}
		}
		if wroteRFRec && !hadRFRec {
			_ = os.Remove(rfRecPath)
		}
		if movedRF && !hadRF {
			//nolint:gosec // G302: restore write bit to move directory back during rollback
			_ = os.Chmod(dstRF, 0o755)
			if os.Rename(dstRF, stagedRF) != nil {
				_ = RemoveTree(dstRF)
			}
		}
	}()

	now := s.now()
	if meta.HasRootfs {
		if _, serr := os.Lstat(stagedRF); serr == nil {
			//nolint:gosec // G302: temporarily restore dir write bit for cross-parent rename before re-sealing read-only
			_ = os.Chmod(stagedRF, 0o755)
			if err := installRootfsDir(stagedRF, dstRF); err != nil {
				return api.ImageRecord{}, err
			}
			movedRF = true
			rfRec := RootfsRecord{
				PlatformDigest: meta.Digest,
				RootHash:       gotRoot,
				TarSHA256:      meta.TarSHA256,
				Entries:        meta.RootfsEntries,
				Bytes:          meta.RootfsBytes,
				ExtractedAt:    now,
			}
			if err := s.writeRootfsRecord(hexDigest, rfRec); err != nil {
				return api.ImageRecord{}, err
			}
			wroteRFRec = true
		}
	}
	if err := os.Rename(stagedImg, dstImg); err != nil {
		return api.ImageRecord{}, fmt.Errorf("install saved rootfs.img: %w", err)
	}
	movedImg = true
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
		return api.ImageRecord{}, err
	}
	committed = true
	return rec, nil
}

func pathExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// DropSaved deletes a staged image save under images/incoming/<saveID>.
func (s *Store) DropSaved(saveID string) error {
	stageDir, err := s.IncomingDir(saveID)
	if err != nil {
		return err
	}
	if _, statErr := os.Stat(stageDir); errors.Is(statErr, os.ErrNotExist) {
		return nil
	}
	incLockPath := s.incomingLockPath(saveID)
	unlockInc, err := lockFile(incLockPath, true)
	if err != nil {
		return err
	}
	defer unlockInc()
	rerr := RemoveTree(stageDir)
	_ = os.Remove(incLockPath)
	return rerr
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
// pruneKeepArrived (1 hour, spec 14.9.4 & 21.3 step 9), coordinating with
// KeepSaved/DropSaved via per-saveID locks.
func (s *Store) pruneIncoming(now time.Time) {
	incDir := filepath.Join(s.Dir, "incoming")
	entries, err := os.ReadDir(incDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		lockPath := s.incomingLockPath(name)
		unlock, lerr := lockFileWithWait(context.Background(), lockPath, 10*time.Millisecond, true)
		if lerr != nil {
			continue
		}
		p := filepath.Join(incDir, name)
		fi, serr := os.Stat(p)
		if serr == nil && now.Sub(fi.ModTime()) >= pruneKeepArrived {
			_ = RemoveTree(p)
			_ = os.Remove(lockPath)
		}
		unlock()
	}
}
