package image

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

func (s *Store) incomingLockPath(saveID string) string {
	return filepath.Join(s.Dir, "incoming", "."+saveID+".lock")
}

func (s *Store) incomingLocksGatePath() string {
	return filepath.Join(s.Dir, ".incoming-locks.lock")
}

// LockIncoming acquires the per-saveID incoming lock coordinated under the
// persistent store-level .incoming-locks.lock gate so no incoming lock file
// can be unlinked while another process holds or waits on any incoming lock,
// while leaving images/incoming/ completely empty when no saves are staged.
// Callers must call the returned unlock function; pass removeLock=true only
// when the staged directory for saveID has been removed.
func (s *Store) LockIncoming(saveID string) (func(removeLock bool), error) {
	if _, err := s.IncomingDir(saveID); err != nil {
		return nil, err
	}
	return s.tryLockIncoming(saveID, imageLockWait)
}

// beforeIncomingSaveLock runs after acquiring the shared .locks.lock gate and
// right before locking .<saveID>.lock. Nil in production; tests use it to
// synchronise lock contention deterministically without sleeps.
var beforeIncomingSaveLock func()

func (s *Store) tryLockIncoming(saveID string, wait time.Duration) (func(removeLock bool), error) {
	unlockGate, err := lockFileWithWait(context.Background(), s.incomingLocksGatePath(), wait, false)
	if err != nil {
		return nil, err
	}
	if beforeIncomingSaveLock != nil {
		beforeIncomingSaveLock()
	}
	lockPath := s.incomingLockPath(saveID)
	unlockSave, err := lockFileWithWait(context.Background(), lockPath, wait, true)
	if err != nil {
		unlockGate()
		return nil, err
	}
	var once sync.Once
	return func(removeLock bool) {
		once.Do(func() {
			unlockSave()
			unlockGate()
			if removeLock {
				s.removeIncomingLockIfUnused(saveID)
			}
		})
	}, nil
}

// removeIncomingLockIfUnused unlinks .<saveID>.lock only when an exclusive
// non-blocking lock on .locks.lock succeeds (proving no process holds or is
// opening any incoming lock) and the staged directory for saveID is absent.
func (s *Store) removeIncomingLockIfUnused(saveID string) {
	unlockGate, err := lockFileWithWait(context.Background(), s.incomingLocksGatePath(), 0, true)
	if err != nil {
		return
	}
	defer unlockGate()
	stageDir := filepath.Join(s.Dir, "incoming", saveID)
	if _, statErr := os.Stat(stageDir); errors.Is(statErr, os.ErrNotExist) {
		_ = os.Remove(s.incomingLockPath(saveID))
	}
}

// KeepSaved promotes images/incoming/<saveID> into the content-addressed image
// store under its rootfs.img SHA-256 digest and returns the installed record
// and saved metadata (isolation spec 21.3 step 9).
func (s *Store) KeepSaved(saveID string) (api.ImageRecord, SaveMeta, error) {
	stageDir, err := s.IncomingDir(saveID)
	if err != nil {
		return api.ImageRecord{}, SaveMeta{}, err
	}
	if _, statErr := os.Stat(stageDir); errors.Is(statErr, os.ErrNotExist) {
		return api.ImageRecord{}, SaveMeta{}, savedNotFoundError(saveID)
	}
	// Acquire the per-saveID incoming lock under the persistent .locks.lock
	// gate before reading or promoting so pruneIncoming cannot race with
	// KeepSaved and unlinking never splits flock inodes.
	unlockInc, err := s.LockIncoming(saveID)
	if err != nil {
		return api.ImageRecord{}, SaveMeta{}, err
	}
	removeIncLock := false
	defer func() {
		unlockInc(removeIncLock)
	}()

	meta, hexDigest, gotRoot, gotBlocks, gotSize, err := readAndVerifyStagedSave(stageDir, saveID)
	if err != nil {
		if _, statErr := os.Stat(stageDir); errors.Is(statErr, os.ErrNotExist) {
			removeIncLock = true
		}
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
	if rerr := RemoveTree(stageDir); rerr == nil {
		removeIncLock = true
	}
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

	hasValidImg := existingSavedImageValid(dstImg, hexDigest, gotRoot)
	hasValidRF := s.existingSavedRootfsValid(hexDigest, gotRoot)
	var movedRF, wroteRFRec, movedImg, committed bool
	defer func() {
		if committed {
			return
		}
		if movedImg {
			if os.Rename(dstImg, stagedImg) != nil {
				_ = os.Remove(dstImg)
			}
		}
		if wroteRFRec {
			_ = os.Remove(rfRecPath)
		}
		if movedRF {
			//nolint:gosec // G302: restore write bit to move directory back during rollback
			_ = os.Chmod(dstRF, 0o755)
			if os.Rename(dstRF, stagedRF) != nil {
				_ = RemoveTree(dstRF)
			}
		}
	}()

	now := s.now()
	var err error
	movedRF, wroteRFRec, err = s.installStagedRootfs(stagedRF, dstRF, hexDigest, meta, gotRoot, now, hasValidRF)
	if err != nil {
		return api.ImageRecord{}, err
	}
	if !hasValidImg {
		if err := os.Rename(stagedImg, dstImg); err != nil {
			return api.ImageRecord{}, fmt.Errorf("install saved rootfs.img: %w", err)
		}
		movedImg = true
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
		return api.ImageRecord{}, err
	}
	committed = true
	return rec, nil
}

func (s *Store) installStagedRootfs(
	stagedRF, dstRF, hexDigest string,
	meta SaveMeta,
	gotRoot string,
	now time.Time,
	hasValidRF bool,
) (movedRF, wroteRFRec bool, err error) {
	if !meta.HasRootfs {
		return false, false, nil
	}
	fi, serr := os.Lstat(stagedRF)
	if serr != nil {
		if errors.Is(serr, os.ErrNotExist) {
			if hasValidRF {
				return false, false, nil
			}
			return false, false, fmt.Errorf("staged rootfs tree is missing for saved image %s: %w", meta.SaveID, serr)
		}
		return false, false, fmt.Errorf("stat staged rootfs: %w", serr)
	}
	if !fi.IsDir() {
		return false, false, errors.New("staged rootfs is not a directory")
	}
	if hasValidRF {
		return false, false, nil
	}
	//nolint:gosec // G302: temporarily restore dir write bit for cross-parent rename before re-sealing read-only
	_ = os.Chmod(stagedRF, 0o755)
	if err := installRootfsDir(stagedRF, dstRF); err != nil {
		return false, false, err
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
		return true, false, err
	}
	return true, true, nil
}

func existingSavedImageValid(dstImg, hexDigest, wantRoot string) bool {
	fi, err := os.Lstat(dstImg)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(dstImg)
	if err != nil {
		return false
	}
	defer f.Close()
	gotRoot, _, _, ierr := InspectExt4Verity(f)
	if ierr != nil {
		return false
	}
	if wantRoot != "" && !strings.EqualFold(gotRoot, wantRoot) {
		return false
	}
	gotSHA, herr := hashFileSHA256(f)
	return herr == nil && gotSHA == hexDigest
}

func (s *Store) existingSavedRootfsValid(hexDigest, wantRoot string) bool {
	rfRec, ok := s.HasRootfs(hexDigest)
	if !ok {
		return false
	}
	return wantRoot == "" || strings.EqualFold(rfRec.RootHash, wantRoot)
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
	unlockInc, err := s.LockIncoming(saveID)
	if err != nil {
		return err
	}
	rerr := RemoveTree(stageDir)
	unlockInc(rerr == nil)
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
			s.pruneOrphanIncomingLock(incDir, name, now)
			continue
		}
		unlock, lerr := s.tryLockIncoming(name, 10*time.Millisecond)
		if lerr != nil {
			continue
		}
		p := filepath.Join(incDir, name)
		fi, serr := os.Stat(p)
		removeLock := false
		if serr == nil && now.Sub(fi.ModTime()) >= pruneKeepArrived {
			if RemoveTree(p) == nil {
				removeLock = true
			}
		}
		unlock(removeLock)
	}
}

func (s *Store) pruneOrphanIncomingLock(incDir, name string, now time.Time) {
	saveID, ok := strings.CutPrefix(name, ".")
	if !ok {
		return
	}
	saveID, ok = strings.CutSuffix(saveID, ".lock")
	if !ok || !isValidSaveID(saveID) {
		return
	}
	lockPath := filepath.Join(incDir, name)
	lfi, err := os.Lstat(lockPath)
	if err != nil || !lfi.Mode().IsRegular() || now.Sub(lfi.ModTime()) < pruneKeepArrived {
		return
	}
	unlock, lerr := s.tryLockIncoming(saveID, 10*time.Millisecond)
	if lerr != nil {
		return
	}
	_, dirErr := os.Stat(filepath.Join(incDir, saveID))
	removeLock := errors.Is(dirErr, os.ErrNotExist)
	unlock(removeLock)
}
