package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/supply/launch"
)

// slotLease is a concrete unexported native lease minted only by acquireSlot
// after flock(LOCK_EX|LOCK_NB) succeeds on slots/<NN>.lock (ADR 0043). It has
// no exported constructor and holds a read-only file descriptor passed directly
// to bwrap --sync-fd so the jail's PID-1 init retains the exact lock open file
// description outside the VMM's files.
type slotLease struct {
	index   int
	acct    slotAccount
	file    *os.File
	ctlFile *os.File
	ops     flockOps
}

func (l *slotLease) release() {
	if l == nil {
		return
	}
	if l.file != nil {
		_ = l.ops.Unlock(l.file)
		_ = l.file.Close()
		l.file = nil
	}
	l.releaseControlLock()
}

// releaseControlLock releases the short-lived per-slot launcher control mutex
// (slots/<NN>.ctl.lock) once slot metadata and VMM launch have completed.
func (l *slotLease) releaseControlLock() {
	if l == nil || l.ctlFile == nil {
		return
	}
	_ = l.ops.Unlock(l.ctlFile)
	_ = l.ctlFile.Close()
	l.ctlFile = nil
}

type slotRecord struct {
	Slot             string `json:"slot"`
	Index            int    `json:"index"`
	Session          string `json:"session,omitempty"`
	OwnerUID         int    `json:"owner_uid,omitempty"`
	SlotUID          int    `json:"slot_uid,omitempty"`
	SlotGID          int    `json:"slot_gid,omitempty"`
	PID              int    `json:"pid,omitempty"`
	Cgroup           string `json:"cgroup,omitempty"`
	CgroupDev        uint64 `json:"cgroup_dev,omitempty"`
	CgroupIno        uint64 `json:"cgroup_ino,omitempty"`
	PendingCgroup    string `json:"pending_cgroup,omitempty"`
	PendingCgroupDev uint64 `json:"pending_cgroup_dev,omitempty"`
	PendingCgroupIno uint64 `json:"pending_cgroup_ino,omitempty"`
	BootID           string `json:"boot_id,omitempty"`
	Vacated          bool   `json:"vacated,omitempty"`
	Quarantined      bool   `json:"quarantined,omitempty"`
	QuarantineReason string `json:"quarantine_reason,omitempty"`
}

// SlotInfo aliases the canonical slot status entry in internal/supply/launch.
type SlotInfo = launch.SlotInfo

// isCurrentBoot conservatively treats an unknown current or recorded boot ID
// as the current boot so an unreadable /proc/sys/kernel/random/boot_id never
// bypasses quarantine, cgroup vacancy or cleanup checks.
func isCurrentBoot(recBoot, curBoot string) bool {
	return curBoot == "" || recBoot == "" || recBoot == curBoot
}

// ensurePriorSlotInactive verifies under the prior slot's control lock that a
// session's previously assigned slot is neither running, quarantined, corrupt,
// nor holding an unvacated cgroup before start, prepare or disk replacement.
func ensurePriorSlotInactive(slotsDir string, rec sessionRecord, lockTimeout time.Duration, ops runtimeOps) error {
	if rec.SlotIndex < 0 {
		return nil
	}
	root, err := os.OpenRoot(slotsDir)
	if err != nil {
		return fmt.Errorf("open slots dir: %w", err)
	}
	defer root.Close()

	ctlFile, err := lockSlotControl(root, rec.SlotIndex, false, lockTimeout, ops)
	if err != nil {
		return fmt.Errorf("lock prior slot %d: %w", rec.SlotIndex, err)
	}
	defer func() {
		_ = ops.Unlock(ctlFile)
		_ = ctlFile.Close()
	}()

	srec, ok, err := readSlotRecord(root, rec.SlotIndex)
	if err != nil {
		return fmt.Errorf("cannot verify prior slot %d for session %s: %w", rec.SlotIndex, rec.Session, err)
	}
	curBoot := ops.BootID()
	if !ok {
		return nil
	}
	if srec.Vacated {
		if srec.PendingCgroup != "" && srec.PendingCgroup == rec.Cgroup && isCurrentBoot(srec.BootID, curBoot) {
			if rerr := retirePendingCgroup(root, rec.SlotIndex, &srec, curBoot, ops); rerr != nil {
				return fmt.Errorf("prior slot %d pending cgroup cleanup: %w", rec.SlotIndex, rerr)
			}
		}
		return nil
	}
	if srec.Session != rec.Session {
		return nil
	}
	slotName := srec.Slot
	if slotName == "" {
		slotName = rec.Slot
	}
	if srec.Quarantined && isCurrentBoot(srec.BootID, curBoot) {
		return fmt.Errorf("session %s prior slot %s is quarantined: %s", rec.Session, slotName, srec.QuarantineReason)
	}
	if f, oerr := root.Open(slotLockFileName(rec.SlotIndex)); oerr == nil {
		ferr := ops.Flock(f, true, true)
		if ferr != nil {
			_ = f.Close()
			if errors.Is(ferr, syscall.EWOULDBLOCK) || errors.Is(ferr, syscall.EAGAIN) {
				return fmt.Errorf("session %s is already running in slot %s", rec.Session, slotName)
			}
			return fmt.Errorf("probe prior slot %s lock: %w", slotName, ferr)
		}
		_ = ops.Unlock(f)
		_ = f.Close()
	} else if !errors.Is(oerr, os.ErrNotExist) {
		return fmt.Errorf("open prior slot %s lock: %w", slotName, oerr)
	}
	if srec.Cgroup != "" && isCurrentBoot(srec.BootID, curBoot) {
		if vacant, reason := ops.CheckCgroupVacancy(srec.Cgroup, srec.CgroupDev, srec.CgroupIno); !vacant {
			return fmt.Errorf("session %s prior slot %s cgroup is not vacant: %s", rec.Session, slotName, reason)
		}
	}
	return nil
}

func slotLockFileName(idx int) string    { return fmt.Sprintf("%02d.lock", idx) }
func slotCtlLockFileName(idx int) string { return fmt.Sprintf("%02d.ctl.lock", idx) }
func slotJSONFileName(idx int) string    { return fmt.Sprintf("%02d.json", idx) }
func slotRunDirName(idx int) string      { return fmt.Sprintf("%02d.run", idx) }

func lockSlotControl(slotsRoot *os.Root, idx int, nonblock bool, timeout time.Duration, ops storeLockOps) (*os.File, error) {
	name := slotCtlLockFileName(idx)
	f, err := slotsRoot.OpenFile(name, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open slot control lock %s: %w", name, err)
	}
	_ = ops.ChownFile(f, 0, 0)
	if nonblock {
		if err := ops.Flock(f, true, true); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("flock slot control lock %s: %w", name, err)
		}
		return f, nil
	}
	if timeout <= 0 {
		timeout = defaultLockTimeout
	}
	if err := flockWithDeadline(f, true, time.Now().Add(timeout), ops); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("flock slot control lock %s: %w", name, err)
	}
	return f, nil
}

func openSlotLockRO(slotsRoot *os.Root, idx int, ops chownOps) (*os.File, error) {
	lockName := slotLockFileName(idx)
	if _, err := slotsRoot.Lstat(lockName); errors.Is(err, os.ErrNotExist) {
		cf, cerr := slotsRoot.OpenFile(lockName, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o644)
		if cerr == nil {
			_ = ops.ChownFile(cf, 0, 0)
			_ = cf.Close()
		} else if !errors.Is(cerr, os.ErrExist) {
			return nil, fmt.Errorf("create slot lock %s: %w", lockName, cerr)
		}
	}
	fi, err := slotsRoot.Lstat(lockName)
	if err != nil {
		return nil, fmt.Errorf("stat slot lock %s: %w", lockName, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("slot lock %s is not a regular file", lockName)
	}
	f, err := slotsRoot.Open(lockName)
	if err != nil {
		return nil, fmt.Errorf("open slot lock %s: %w", lockName, err)
	}
	return f, nil
}

func readSlotRecord(slotsRoot *os.Root, idx int) (slotRecord, bool, error) {
	raw, err := slotsRoot.ReadFile(slotJSONFileName(idx))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return slotRecord{}, false, nil
		}
		return slotRecord{}, false, fmt.Errorf("read slot record %d: %w", idx, err)
	}
	var rec slotRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return slotRecord{}, false, fmt.Errorf("decode slot record %d: %w", idx, err)
	}
	return rec, true, nil
}

func writeSlotRecord(slotsRoot *os.Root, idx int, rec slotRecord, ops atomicFileOps) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("encode slot record %d: %w", idx, err)
	}
	raw = append(raw, '\n')
	if err := writeFileAtomicInRoot(slotsRoot, slotJSONFileName(idx), raw, 0o644, 0, 0, ops); err != nil {
		return fmt.Errorf("write slot record %d: %w", idx, err)
	}
	return nil
}

type slotAcquireError struct {
	code string
	msg  string
}

func (e *slotAcquireError) Error() string { return e.msg }

func acquireSlot(cfg Config, ops runtimeOps) (*slotLease, error) {
	slotsRoot, err := os.OpenRoot(cfg.slotsDir())
	if err != nil {
		return nil, &slotAcquireError{code: "launcher_refused", msg: fmt.Sprintf("open slots dir: %v", err)}
	}
	defer slotsRoot.Close()

	count := cfg.slotCount()
	curBoot := ops.BootID()
	var lastRefusal string

	for idx := range count {
		res := tryAcquireOneSlot(cfg, slotsRoot, idx, curBoot, ops)
		if res.fatal != nil {
			return nil, res.fatal
		}
		if res.lease != nil {
			return res.lease, nil
		}
		if res.skipRefusal != "" {
			lastRefusal = res.skipRefusal
		}
	}

	if lastRefusal != "" {
		return nil, &slotAcquireError{code: "launcher_refused", msg: lastRefusal}
	}
	return nil, &slotAcquireError{
		code: "no_room",
		msg:  fmt.Sprintf("no free slot: %d sandboxes run under accounts of their own", count),
	}
}

type slotAttempt struct {
	lease       *slotLease
	skipRefusal string
	fatal       *slotAcquireError
}

func tryAcquireOneSlot(cfg Config, slotsRoot *os.Root, idx int, curBoot string, ops runtimeOps) slotAttempt {
	ctlFile, cerr := lockSlotControl(slotsRoot, idx, true, 0, ops)
	if cerr != nil {
		if errors.Is(cerr, syscall.EWOULDBLOCK) || errors.Is(cerr, syscall.EAGAIN) {
			return slotAttempt{}
		}
		return slotAttempt{skipRefusal: cerr.Error()}
	}
	unlockCtl := func() {
		_ = ops.Unlock(ctlFile)
		_ = ctlFile.Close()
	}

	f, oerr := openSlotLockRO(slotsRoot, idx, ops)
	if oerr != nil {
		unlockCtl()
		return slotAttempt{skipRefusal: oerr.Error()}
	}
	if ferr := ops.Flock(f, true, true); ferr != nil {
		_ = f.Close()
		unlockCtl()
		if errors.Is(ferr, syscall.EWOULDBLOCK) || errors.Is(ferr, syscall.EAGAIN) {
			return slotAttempt{}
		}
		return slotAttempt{skipRefusal: ferr.Error()}
	}
	releaseBoth := func() {
		_ = ops.Unlock(f)
		_ = f.Close()
		unlockCtl()
	}

	slotName := cfg.slotName(idx)
	prev, hasPrev, refusal := checkSlotRecordVacancy(slotsRoot, idx, slotName, curBoot, ops)
	if refusal != "" {
		releaseBoth()
		return slotAttempt{skipRefusal: refusal}
	}

	acct, lerr := ops.LookupSlot(slotName)
	if lerr != nil {
		releaseBoth()
		return slotAttempt{fatal: &slotAcquireError{code: "launcher_refused", msg: lerr.Error()}}
	}

	var prevCg string
	var prevDev, prevIno uint64
	if hasPrev && isCurrentBoot(prev.BootID, curBoot) {
		prevCg, prevDev, prevIno = prev.Cgroup, prev.CgroupDev, prev.CgroupIno
	}
	if kerr := ops.KillSlotProcesses(slotName, acct.UID, acct.GID, prevCg, prevDev, prevIno); kerr != nil {
		releaseBoth()
		return slotAttempt{fatal: &slotAcquireError{code: "launcher_refused", msg: kerr.Error()}}
	}
	if prevCg != "" {
		if werr := vacateSlotAndRemoveCgroup(slotsRoot, idx, prev, curBoot, ops); werr != nil {
			releaseBoth()
			return slotAttempt{skipRefusal: werr.Error()}
		}
	} else if hasPrev && prev.PendingCgroup != "" {
		if rerr := retirePendingCgroup(slotsRoot, idx, &prev, curBoot, ops); rerr != nil {
			releaseBoth()
			return slotAttempt{skipRefusal: rerr.Error()}
		}
	}

	return slotAttempt{
		lease: &slotLease{
			index:   idx,
			acct:    acct,
			file:    f,
			ctlFile: ctlFile,
			ops:     ops,
		},
	}
}

func checkSlotRecordVacancy(slotsRoot *os.Root, idx int, slotName, curBoot string, ops runtimeOps) (slotRecord, bool, string) {
	prev, hasPrev, rerr := readSlotRecord(slotsRoot, idx)
	if rerr != nil {
		// Corrupt slot metadata on the current boot: quarantine rather than
		// blindly reusing an unknown slot state.
		_ = writeSlotRecord(slotsRoot, idx, slotRecord{
			Slot:             slotName,
			Index:            idx,
			BootID:           curBoot,
			Quarantined:      true,
			QuarantineReason: "corrupt slot record",
		}, ops)
		return slotRecord{}, false, "slot " + slotName + " quarantined: corrupt slot record"
	}
	if hasPrev && prev.Quarantined && isCurrentBoot(prev.BootID, curBoot) {
		return prev, true, "slot " + slotName + " is quarantined: " + prev.QuarantineReason
	}
	// ADR 0043: after acquiring a slot lock, require a fresh native vacancy
	// check of the previous allocation's same root-created cgroup and current
	// kernel boot identity. A missing or changed object is quarantined.
	if hasPrev && !prev.Vacated && prev.Cgroup != "" && isCurrentBoot(prev.BootID, curBoot) {
		if vacant, reason := ops.CheckCgroupVacancy(prev.Cgroup, prev.CgroupDev, prev.CgroupIno); !vacant {
			prev.Quarantined = true
			prev.QuarantineReason = reason
			_ = writeSlotRecord(slotsRoot, idx, prev, ops)
			return prev, true, "slot " + slotName + " quarantined: " + reason
		}
	}
	return prev, hasPrev, ""
}

func handleSlots(cfg Config) response {
	ops := cfg.runtimeOps()
	if _, err := resolveCallerIdentity(cfg); err != nil {
		return errCodeResp("launcher_refused", err.Error())
	}
	slotsDir := cfg.slotsDir()
	slotsRoot, err := os.OpenRoot(slotsDir)
	if err != nil {
		return errResp(fmt.Sprintf("open slots dir: %v", err))
	}
	defer slotsRoot.Close()

	count := cfg.slotCount()
	curBoot := ops.BootID()
	out := make([]SlotInfo, 0, count)
	for idx := range count {
		name := cfg.slotName(idx)
		info := SlotInfo{Slot: name, Index: idx}
		if rec, ok, rerr := readSlotRecord(slotsRoot, idx); rerr == nil && ok {
			if rec.Quarantined && isCurrentBoot(rec.BootID, curBoot) {
				info.Quarantined = true
			}
			info.Session = rec.Session
			info.OwnerUID = rec.OwnerUID
		}
		if f, err := slotsRoot.Open(slotLockFileName(idx)); err == nil {
			if ferr := ops.Flock(f, true, true); ferr != nil {
				if errors.Is(ferr, syscall.EWOULDBLOCK) || errors.Is(ferr, syscall.EAGAIN) {
					info.InUse = true
				}
			} else {
				_ = ops.Unlock(f)
			}
			_ = f.Close()
		}
		if !info.InUse && !info.Quarantined {
			info.Session = ""
			info.OwnerUID = 0
		}
		out = append(out, info)
	}
	return response{OK: true, Slots: out}
}

func markSlotVacated(slotsRoot *os.Root, idx int, sessionID, bootID string, ops runtimeOps) error {
	if idx < 0 {
		return nil
	}
	rec, ok, err := readSlotRecord(slotsRoot, idx)
	if err != nil {
		return fmt.Errorf("read slot record %d: %w", idx, err)
	}
	if !ok || rec.Session != sessionID {
		return nil
	}
	return vacateSlotAndRemoveCgroup(slotsRoot, idx, rec, bootID, ops)
}

// vacateSlotAndRemoveCgroup commits the vacated slot record with a pending
// cgroup cleanup record BEFORE removing the verified cgroup so a storage
// failure never leaves a live record pointing at a deleted cgroup, and a
// cgroup removal failure preserves the verified (path, dev, ino) for retry.
func vacateSlotAndRemoveCgroup(slotsRoot *os.Root, idx int, rec slotRecord, curBoot string, ops runtimeOps) error {
	cgPath, cgDev, cgIno, recBoot := rec.Cgroup, rec.CgroupDev, rec.CgroupIno, rec.BootID
	rec.Session = ""
	rec.OwnerUID = 0
	rec.PID = 0
	rec.Cgroup = ""
	rec.CgroupDev = 0
	rec.CgroupIno = 0
	rec.Vacated = true
	if cgPath != "" && isCurrentBoot(recBoot, curBoot) {
		rec.PendingCgroup = cgPath
		rec.PendingCgroupDev = cgDev
		rec.PendingCgroupIno = cgIno
	}
	if err := writeSlotRecord(slotsRoot, idx, rec, ops); err != nil {
		return err
	}
	cleanupSlotRunConfig(slotsRoot, idx)
	return retirePendingCgroup(slotsRoot, idx, &rec, curBoot, ops)
}

func retirePendingCgroup(slotsRoot *os.Root, idx int, rec *slotRecord, curBoot string, ops runtimeOps) error {
	if rec.PendingCgroup == "" {
		return nil
	}
	if isCurrentBoot(rec.BootID, curBoot) {
		if err := ops.RemoveCgroup(rec.PendingCgroup, rec.PendingCgroupDev, rec.PendingCgroupIno); err != nil {
			return fmt.Errorf("remove pending slot %d cgroup %s: %w", idx, rec.PendingCgroup, err)
		}
	}
	rec.PendingCgroup = ""
	rec.PendingCgroupDev = 0
	rec.PendingCgroupIno = 0
	return writeSlotRecord(slotsRoot, idx, *rec, ops)
}
