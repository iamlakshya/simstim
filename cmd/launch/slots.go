package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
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
	ops     runtimeOps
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
	CgroupIno        uint64 `json:"cgroup_ino,omitempty"`
	BootID           string `json:"boot_id,omitempty"`
	Vacated          bool   `json:"vacated,omitempty"`
	Quarantined      bool   `json:"quarantined,omitempty"`
	QuarantineReason string `json:"quarantine_reason,omitempty"`
}

// SlotInfo is one slot entry returned by op `slots`.
type SlotInfo struct {
	Slot        string `json:"slot"`
	Index       int    `json:"index"`
	InUse       bool   `json:"in_use"`
	Session     string `json:"session,omitempty"`
	OwnerUID    int    `json:"owner_uid,omitempty"`
	Quarantined bool   `json:"quarantined,omitempty"`
}

func slotLockFileName(idx int) string    { return fmt.Sprintf("%02d.lock", idx) }
func slotCtlLockFileName(idx int) string { return fmt.Sprintf("%02d.ctl.lock", idx) }
func slotJSONFileName(idx int) string    { return fmt.Sprintf("%02d.json", idx) }

func lockSlotControl(slotsRoot *os.Root, idx int, nonblock bool, ops runtimeOps) (*os.File, error) {
	name := slotCtlLockFileName(idx)
	f, err := slotsRoot.OpenFile(name, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open slot control lock %s: %w", name, err)
	}
	_ = ops.ChownFile(f, 0, 0)
	if err := ops.Flock(f, true, nonblock); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("flock slot control lock %s: %w", name, err)
	}
	return f, nil
}

func openSlotLockRO(slotsRoot *os.Root, idx int, ops runtimeOps) (*os.File, error) {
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

func writeSlotRecord(slotsRoot *os.Root, idx int, rec slotRecord, ops runtimeOps) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("encode slot record %d: %w", idx, err)
	}
	raw = append(raw, '\n')
	name := slotJSONFileName(idx)
	tmp := "." + name + "." + randomHex8() + ".tmp"
	f, err := slotsRoot.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("create slot record temp %s: %w", tmp, err)
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = slotsRoot.Remove(tmp)
		}
	}()
	if _, err := f.Write(raw); err != nil {
		return fmt.Errorf("write slot record %s: %w", name, err)
	}
	if err := f.Chmod(0o644); err != nil {
		return fmt.Errorf("chmod slot record %s: %w", name, err)
	}
	if err := ops.ChownFile(f, 0, 0); err != nil {
		return fmt.Errorf("chown slot record %s: %w", name, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync slot record %s: %w", name, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close slot record %s: %w", name, err)
	}
	if err := slotsRoot.Rename(tmp, name); err != nil {
		return fmt.Errorf("rename slot record %s: %w", name, err)
	}
	ok = true
	ops.DirFSync(slotsRoot)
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
	ctlFile, cerr := lockSlotControl(slotsRoot, idx, true, ops)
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
	var prevIno uint64
	if hasPrev && curBoot != "" && prev.BootID == curBoot {
		prevCg, prevIno = prev.Cgroup, prev.CgroupIno
	}
	if kerr := ops.KillSlotProcesses(slotName, acct.UID, acct.GID, prevCg, prevIno); kerr != nil {
		releaseBoth()
		return slotAttempt{fatal: &slotAcquireError{code: "launcher_refused", msg: kerr.Error()}}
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
	if hasPrev && prev.Quarantined && (curBoot == "" || prev.BootID == "" || prev.BootID == curBoot) {
		return prev, true, "slot " + slotName + " is quarantined: " + prev.QuarantineReason
	}
	// ADR 0043: after acquiring a slot lock, require a fresh native vacancy
	// check of the previous allocation's same root-created cgroup and current
	// kernel boot identity. A missing or changed object is quarantined.
	if hasPrev && !prev.Vacated && prev.Cgroup != "" && curBoot != "" && prev.BootID == curBoot {
		if vacant, reason := ops.CheckCgroupVacancy(prev.Cgroup, prev.CgroupIno); !vacant {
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
			if rec.Quarantined && (curBoot == "" || rec.BootID == "" || rec.BootID == curBoot) {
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

func markSlotVacated(slotsDir string, idx int, sessionID, bootID string, ops runtimeOps) {
	if idx < 0 {
		return
	}
	slotsRoot, err := os.OpenRoot(slotsDir)
	if err != nil {
		return
	}
	defer slotsRoot.Close()
	rec, ok, err := readSlotRecord(slotsRoot, idx)
	if err != nil || !ok || rec.Session != sessionID {
		return
	}
	if rec.Cgroup != "" && (bootID == "" || rec.BootID == "" || rec.BootID == bootID) {
		ops.RemoveCgroup(rec.Cgroup, rec.CgroupIno)
	}
	rec.Session = ""
	rec.OwnerUID = 0
	rec.PID = 0
	rec.Cgroup = ""
	rec.CgroupIno = 0
	rec.Vacated = true
	_ = writeSlotRecord(slotsRoot, idx, rec, ops)
}

func resolveSessionDiskPath(ref string) (sessID, relPath string, isCheckpoint bool) {
	if sess, ts, ok := splitCopyRef(ref); ok {
		return sess, filepath.Join("checkpoints", ts+".disk"), true
	}
	return ref, "session.disk", false
}

func splitCopyRef(ref string) (sess, ts string, ok bool) {
	idx := -1
	const sep = "/checkpoints/"
	for i := 0; i+len(sep) <= len(ref); i++ {
		if ref[i:i+len(sep)] == sep {
			idx = i
			break
		}
	}
	if idx < 0 {
		return "", "", false
	}
	return ref[:idx], ref[idx+len(sep):], true
}
