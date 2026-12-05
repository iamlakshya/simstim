package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

type sessionRecord struct {
	Session   string   `json:"session"`
	OwnerUID  int      `json:"owner_uid"`
	OwnerGID  int      `json:"owner_gid"`
	Slot      string   `json:"slot,omitempty"`
	SlotIndex int      `json:"slot_index"`
	SlotUID   int      `json:"slot_uid,omitempty"`
	SlotGID   int      `json:"slot_gid,omitempty"`
	PID       int      `json:"pid,omitempty"`
	Cgroup    string   `json:"cgroup,omitempty"`
	CgroupDev uint64   `json:"cgroup_dev,omitempty"`
	CgroupIno uint64   `json:"cgroup_ino,omitempty"`
	BootID    string   `json:"boot_id,omitempty"`
	Digests   []string `json:"digests,omitempty"`
}

type sessionLock struct {
	id   string
	root *os.Root
	file *os.File
	ops  flockOps
}

func (l *sessionLock) unlock() {
	if l == nil {
		return
	}
	if l.file != nil {
		_ = l.ops.Unlock(l.file)
		_ = l.file.Close()
		l.file = nil
	}
	if l.root != nil {
		_ = l.root.Close()
		l.root = nil
	}
}

// flockWithDeadline acquires flock(LOCK_EX|LOCK_NB or LOCK_SH|LOCK_NB) with
// bounded retries until deadline so a stalled process can never hang another
// launcher invocation indefinitely.
func flockWithDeadline(f *os.File, exclusive bool, deadline time.Time, ops flockOps) error {
	for {
		err := ops.Flock(f, exclusive, true)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("flock: %w", err)
		}
		if !time.Now().Before(deadline) {
			return errors.New("lock wait timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// lockSession acquires flock(LOCK_EX) on sessions/<id>.lock within timeout and
// verifies that the locked file descriptor's inode still matches
// sessions/<id>.lock so that a concurrent destroy cannot create two active
// locks on different inodes for the same session ID (ADR 0043, spec 21.9).
func lockSession(sessionsDir, id string, timeout time.Duration, ops sessionLockOps) (*sessionLock, error) {
	if timeout <= 0 {
		timeout = defaultLockTimeout
	}
	deadline := time.Now().Add(timeout)
	root, err := os.OpenRoot(sessionsDir)
	if err != nil {
		return nil, fmt.Errorf("open sessions dir: %w", err)
	}
	lockName := id + ".lock"
	for range 32 {
		f, err := root.OpenFile(lockName, os.O_CREATE|os.O_RDWR, 0o644)
		if err != nil {
			_ = root.Close()
			return nil, fmt.Errorf("open session lock %s: %w", id, err)
		}
		_ = ops.ChownFile(f, 0, 0)
		if err := flockWithDeadline(f, true, deadline, ops); err != nil {
			_ = f.Close()
			_ = root.Close()
			return nil, fmt.Errorf("flock session %s: %w", id, err)
		}
		fiFD, err1 := f.Stat()
		fiPath, err2 := root.Lstat(lockName)
		if err1 == nil && err2 == nil && fiPath.Mode().IsRegular() {
			d1, i1, ok1 := ops.FileDevIno(fiFD)
			d2, i2, ok2 := ops.FileDevIno(fiPath)
			if !ok1 || !ok2 || (d1 == d2 && i1 == i2) {
				return &sessionLock{id: id, root: root, file: f, ops: ops}, nil
			}
		}
		_ = ops.Unlock(f)
		_ = f.Close()
	}
	_ = root.Close()
	return nil, fmt.Errorf("could not acquire stable lock for session %s", id)
}

func lockTwoSessions(sessionsDir, a, b string, timeout time.Duration, ops sessionLockOps) (unlock func(), err error) {
	if a == b {
		l, err := lockSession(sessionsDir, a, timeout, ops)
		if err != nil {
			return nil, err
		}
		return l.unlock, nil
	}
	first, second := a, b
	if second < first {
		first, second = second, first
	}
	l1, err := lockSession(sessionsDir, first, timeout, ops)
	if err != nil {
		return nil, err
	}
	l2, err := lockSession(sessionsDir, second, timeout, ops)
	if err != nil {
		l1.unlock()
		return nil, err
	}
	return func() {
		l2.unlock()
		l1.unlock()
	}, nil
}

func readSessionRecord(sessionsDir, id string) (sessionRecord, bool, error) {
	root, err := os.OpenRoot(sessionsDir)
	if err != nil {
		return sessionRecord{}, false, fmt.Errorf("open sessions dir: %w", err)
	}
	defer root.Close()
	raw, err := root.ReadFile(id + ".json")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sessionRecord{}, false, nil
		}
		return sessionRecord{}, false, fmt.Errorf("read session record %s: %w", id, err)
	}
	var rec sessionRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return sessionRecord{}, false, fmt.Errorf("decode session record %s: %w", id, err)
	}
	return rec, true, nil
}

func writeSessionRecord(sessionsDir, id string, rec sessionRecord, ops atomicFileOps) error {
	root, err := os.OpenRoot(sessionsDir)
	if err != nil {
		return fmt.Errorf("open sessions dir: %w", err)
	}
	defer root.Close()
	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("encode session record %s: %w", id, err)
	}
	raw = append(raw, '\n')
	if err := writeFileAtomicInRoot(root, id+".json", raw, 0o644, 0, 0, ops); err != nil {
		return fmt.Errorf("write session record %s: %w", id, err)
	}
	return nil
}

func resolveSessionDiskPath(ref string) (sessID, relPath string, isCheckpoint bool) {
	if sess, ts, ok := strings.Cut(ref, "/checkpoints/"); ok {
		return sess, filepath.Join("checkpoints", ts+".disk"), true
	}
	return ref, "session.disk", false
}

// handleCopy performs a single-file clone or sparse copy inside vms/ for fork
// (session -> session) and checkpoints (session <-> session/checkpoints/<ts>)
// strictly via os.Root, enforcing caller ownership on both sides (spec 21.9).
func handleCopy(cfg Config, req copyRequest) response {
	ops := cfg.runtimeOps()
	caller, err := resolveCallerIdentity(cfg)
	if err != nil {
		return errCodeResp("launcher_refused", err.Error())
	}
	fromSess, fromRel, fromIsCP := resolveSessionDiskPath(req.From)
	toSess, toRel, toIsCP := resolveSessionDiskPath(req.To)

	unlock, err := lockTwoSessions(cfg.sessionsDir(), fromSess, toSess, cfg.lockTimeout(), ops)
	if err != nil {
		return errResp(err.Error())
	}
	defer unlock()

	// Hold the shared store lock across source-record validation and
	// destination-record publication (matching handleStart's session -> store
	// lock order) so concurrent handlePrune cannot miss newly pinned digests.
	unlockStore, err := lockStore(cfg.storeDir(), false, cfg.lockTimeout(), ops)
	if err != nil {
		return errResp(err.Error())
	}
	defer unlockStore()

	fromRec, toRec, hasTo, refusal := verifyCopyOwnership(cfg.sessionsDir(), fromSess, toSess, caller.UID)
	if refusal != nil {
		return *refusal
	}
	// Never replace an active session's live session.disk while its VMM is
	// still running or unvacated; writing a checkpoint file (toIsCP == true)
	// remains allowed while the source VMM is frozen.
	if !toIsCP && hasTo {
		if err := ensurePriorSlotInactive(cfg.slotsDir(), toRec, cfg.lockTimeout(), ops); err != nil {
			return errCodeResp("launcher_refused", err.Error())
		}
	}

	dstUID := 0
	if hasTo && toRec.SlotUID > 0 {
		dstUID = toRec.SlotUID
	}
	cctx, cancel := context.WithTimeout(context.Background(), cfg.copyTimeout())
	defer cancel()
	if err := performSessionDiskCopy(cctx, cfg, req, fromSess, fromRel, fromIsCP, toSess, toRel, toIsCP, fromRec, hasTo, caller, dstUID, ops); err != nil {
		return errResp(err.Error())
	}
	return response{OK: true}
}

func verifyCopyOwnership(sessionsDir, fromSess, toSess string, callerUID int) (fromRec, toRec sessionRecord, hasTo bool, refusal *response) {
	rec, hasFrom, err := readSessionRecord(sessionsDir, fromSess)
	if err != nil {
		r := errResp(fmt.Sprintf("read source session %s: %v", fromSess, err))
		return sessionRecord{}, sessionRecord{}, false, &r
	}
	if !hasFrom {
		r := errResp(fmt.Sprintf("source session %s not found", fromSess))
		return sessionRecord{}, sessionRecord{}, false, &r
	}
	if rec.OwnerUID != callerUID {
		r := errCodeResp("launcher_refused", fmt.Sprintf("session %s belongs to another user", fromSess))
		return sessionRecord{}, sessionRecord{}, false, &r
	}

	destRec, exists, err := readSessionRecord(sessionsDir, toSess)
	if err != nil {
		r := errResp(fmt.Sprintf("read destination session %s: %v", toSess, err))
		return sessionRecord{}, sessionRecord{}, false, &r
	}
	if exists && destRec.OwnerUID != callerUID {
		r := errCodeResp("launcher_refused", fmt.Sprintf("session %s belongs to another user", toSess))
		return sessionRecord{}, sessionRecord{}, false, &r
	}
	return rec, destRec, exists, nil
}

func performSessionDiskCopy(
	ctx context.Context, cfg Config, req copyRequest,
	fromSess, fromRel string, fromIsCP bool,
	toSess, toRel string, toIsCP bool,
	fromRec sessionRecord, hasTo bool,
	caller callerIdentity, dstUID int, ops runtimeOps,
) error {
	vmsDir := cfg.vmsDir()
	vmsRoot, err := os.OpenRoot(vmsDir)
	if err != nil {
		return fmt.Errorf("open vms dir: %w", err)
	}
	defer vmsRoot.Close()

	maxBytes := cfg.maxCopyBytes()
	srcFile, srcSize, closeSrc, err := openRegularInSessionVM(vmsRoot, fromSess, fromRel, fromIsCP, req.From, maxBytes)
	if err != nil {
		return err
	}
	defer closeSrc()

	// Record ownership and pinned digests for a brand-new destination session
	// BEFORE creating vms/<toSess>/ so a copy failure never leaves an unowned
	// directory that destroy refuses or another user reclaims (spec 21.9).
	if !hasTo {
		newRec := sessionRecord{
			Session:   toSess,
			OwnerUID:  caller.UID,
			OwnerGID:  caller.GID,
			SlotIndex: -1,
			Digests:   slices.Clone(fromRec.Digests),
		}
		if err := writeSessionRecord(cfg.sessionsDir(), toSess, newRec, ops); err != nil {
			return fmt.Errorf("write destination session record %s: %w", toSess, err)
		}
	}

	dstDirRoot, dstBase, closeDstRoot, err := openCopyDestDir(vmsRoot, toSess, toRel, toIsCP, dstUID, caller.GID, ops)
	if err != nil {
		return err
	}
	defer closeDstRoot()

	if dstFI, derr := dstDirRoot.Lstat(dstBase); derr == nil && !dstFI.Mode().IsRegular() {
		return fmt.Errorf("destination %s is not a regular file", req.To)
	}

	tmpName := "." + dstBase + "." + randomHex8() + ".tmp"
	if err := copyFileIntoRootTemp(ctx, dstDirRoot, srcFile, srcSize, maxBytes, tmpName, dstUID, caller.GID, ops); err != nil {
		return fmt.Errorf("copy disk %s -> %s: %w", req.From, req.To, err)
	}

	if err := dstDirRoot.Rename(tmpName, dstBase); err != nil {
		_ = dstDirRoot.Remove(tmpName)
		return fmt.Errorf("replace destination disk %s: %w", req.To, err)
	}
	if err := ops.DirFSync(dstDirRoot); err != nil {
		return fmt.Errorf("fsync destination dir %s: %w", req.To, err)
	}
	return nil
}

func openRegularInSessionVM(vmsRoot *os.Root, sessID, relPath string, isCP bool, ref string, maxBytes int64) (*os.File, int64, func(), error) {
	sessRoot, err := vmsRoot.OpenRoot(sessID)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("open source vm dir %s: %w", sessID, err)
	}
	openRoot := sessRoot
	base := "session.disk"
	var cpRoot *os.Root
	if isCP {
		cpRoot, err = sessRoot.OpenRoot("checkpoints")
		if err != nil {
			_ = sessRoot.Close()
			return nil, 0, nil, fmt.Errorf("open source checkpoints dir %s: %w", ref, err)
		}
		openRoot = cpRoot
		base = filepath.Base(relPath)
	}
	f, err := openRootFileNoFollowNonBlock(openRoot, base, os.O_RDONLY, 0)
	if err != nil {
		if cpRoot != nil {
			_ = cpRoot.Close()
		}
		_ = sessRoot.Close()
		return nil, 0, nil, fmt.Errorf("open source disk %s: %w", ref, err)
	}
	fi, serr := f.Stat()
	if serr != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		if cpRoot != nil {
			_ = cpRoot.Close()
		}
		_ = sessRoot.Close()
		return nil, 0, nil, fmt.Errorf("source disk %s is not a regular file", ref)
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		_ = f.Close()
		if cpRoot != nil {
			_ = cpRoot.Close()
		}
		_ = sessRoot.Close()
		return nil, 0, nil, fmt.Errorf("source disk %s size %d exceeds maximum %d bytes", ref, fi.Size(), maxBytes)
	}
	return f, fi.Size(), func() {
		_ = f.Close()
		if cpRoot != nil {
			_ = cpRoot.Close()
		}
		_ = sessRoot.Close()
	}, nil
}

func openCopyDestDir(vmsRoot *os.Root, toSess, toRel string, toIsCP bool, dstUID, callerGID int, ops chownOps) (*os.Root, string, func(), error) {
	dstSessRoot, err := ensureSubdirInRoot(vmsRoot, toSess, dstUID, callerGID, ops)
	if err != nil {
		return nil, "", nil, fmt.Errorf("prepare destination vm dir %s: %w", toSess, err)
	}
	if !toIsCP {
		return dstSessRoot, "session.disk", func() { _ = dstSessRoot.Close() }, nil
	}
	cpRoot, err := ensureSubdirInRoot(dstSessRoot, "checkpoints", dstUID, callerGID, ops)
	if err != nil {
		_ = dstSessRoot.Close()
		return nil, "", nil, fmt.Errorf("prepare checkpoints dir: %w", err)
	}
	return cpRoot, filepath.Base(toRel), func() {
		_ = cpRoot.Close()
		_ = dstSessRoot.Close()
	}, nil
}

func copyFileIntoRootTemp(ctx context.Context, dstDirRoot *os.Root, srcFile *os.File, wantSize, maxBytes int64, tmpName string, dstUID, callerGID int, ops copyOps) error {
	dstFile, err := dstDirRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o660)
	if err != nil {
		return fmt.Errorf("create temp copy file: %w", err)
	}
	ok := false
	defer func() {
		_ = dstFile.Close()
		if !ok {
			_ = dstDirRoot.Remove(tmpName)
		}
	}()
	if err := ops.CloneOrCopy(ctx, srcFile, dstFile, wantSize, maxBytes); err != nil {
		return fmt.Errorf("clone or copy disk: %w", err)
	}
	if err := ops.ChownFile(dstFile, dstUID, callerGID); err != nil {
		return fmt.Errorf("chown copied disk: %w", err)
	}
	if err := dstFile.Chmod(0o660); err != nil {
		return fmt.Errorf("chmod copied disk: %w", err)
	}
	if err := dstFile.Sync(); err != nil {
		return fmt.Errorf("sync copied disk: %w", err)
	}
	if err := dstFile.Close(); err != nil {
		return fmt.Errorf("close copied disk: %w", err)
	}
	ok = true
	return nil
}
