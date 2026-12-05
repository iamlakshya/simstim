package main

import (
	"errors"
	"fmt"
	"os"
	"time"
)

func handleKill(cfg Config, req sessionRequest) response {
	ops := cfg.runtimeOps()
	caller, err := resolveCallerIdentity(cfg)
	if err != nil {
		return errCodeResp("launcher_refused", err.Error())
	}

	lock, err := lockSession(cfg.sessionsDir(), req.Session, cfg.lockTimeout(), ops)
	if err != nil {
		return errResp(err.Error())
	}
	defer lock.unlock()

	rec, ok, err := readSessionRecord(cfg.sessionsDir(), req.Session)
	if err != nil {
		return errResp(fmt.Sprintf("read session record %s: %v", req.Session, err))
	}
	if !ok {
		return errResp(fmt.Sprintf("session %s not found", req.Session))
	}
	if rec.OwnerUID != caller.UID {
		return errCodeResp("launcher_refused", fmt.Sprintf("session %s belongs to another user", req.Session))
	}

	if err := stopSessionSlot(&rec, cfg.slotsDir(), cfg.lockTimeout(), ops); err != nil {
		return errCodeResp("launcher_refused", err.Error())
	}
	if err := writeSessionRecord(cfg.sessionsDir(), req.Session, rec, ops); err != nil {
		return errResp(fmt.Sprintf("update session record %s: %v", req.Session, err))
	}
	return response{OK: true}
}

func handleDestroy(cfg Config, req sessionRequest) response {
	ops := cfg.runtimeOps()
	caller, err := resolveCallerIdentity(cfg)
	if err != nil {
		return errCodeResp("launcher_refused", err.Error())
	}

	lock, err := lockSession(cfg.sessionsDir(), req.Session, cfg.lockTimeout(), ops)
	if err != nil {
		return errResp(err.Error())
	}
	defer lock.unlock()

	rec, ok, err := readSessionRecord(cfg.sessionsDir(), req.Session)
	if err != nil {
		return errResp(fmt.Sprintf("read session record %s: %v", req.Session, err))
	}
	if !ok {
		return errResp(fmt.Sprintf("session %s not found", req.Session))
	}
	if rec.OwnerUID != caller.UID {
		return errCodeResp("launcher_refused", fmt.Sprintf("session %s belongs to another user", req.Session))
	}

	if err := stopSessionSlot(&rec, cfg.slotsDir(), cfg.lockTimeout(), ops); err != nil {
		return errCodeResp("launcher_refused", err.Error())
	}

	vmsRoot, err := os.OpenRoot(cfg.vmsDir())
	if err != nil {
		return errResp(fmt.Sprintf("open vms dir: %v", err))
	}
	defer vmsRoot.Close()
	if err := removeTreeInRoot(vmsRoot, req.Session); err != nil {
		return errResp(fmt.Sprintf("remove vm dir %s: %v", req.Session, err))
	}
	if err := ops.DirFSync(vmsRoot); err != nil {
		return errResp(fmt.Sprintf("fsync vms dir: %v", err))
	}

	// Remove session JSON and lock while still holding the session lock fd so
	// lockSession's inode verification serialises any concurrent waiter.
	if err := lock.root.Remove(req.Session + ".json"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errResp(fmt.Sprintf("remove session record %s: %v", req.Session, err))
	}
	_ = lock.root.Remove(req.Session + ".lock")
	if err := ops.DirFSync(lock.root); err != nil {
		return errResp(fmt.Sprintf("fsync sessions dir: %v", err))
	}
	return response{OK: true}
}

func stopSessionSlot(rec *sessionRecord, slotsDir string, lockTimeout time.Duration, ops runtimeOps) error {
	if rec.Slot == "" && rec.SlotIndex < 0 {
		return nil
	}
	if rec.SlotIndex >= 0 {
		if err := stopOwnedSlotLocked(rec, slotsDir, lockTimeout, ops); err != nil {
			return err
		}
	}
	rec.Slot = ""
	rec.SlotIndex = -1
	rec.SlotUID = 0
	rec.SlotGID = 0
	rec.PID = 0
	rec.Cgroup = ""
	rec.CgroupDev = 0
	rec.CgroupIno = 0
	return nil
}

func stopOwnedSlotLocked(rec *sessionRecord, slotsDir string, lockTimeout time.Duration, ops runtimeOps) error {
	slotsRoot, err := os.OpenRoot(slotsDir)
	if err != nil {
		return fmt.Errorf("open slots dir: %w", err)
	}
	defer slotsRoot.Close()

	ctlFile, err := lockSlotControl(slotsRoot, rec.SlotIndex, false, lockTimeout, ops)
	if err != nil {
		return fmt.Errorf("lock slot control %d: %w", rec.SlotIndex, err)
	}
	defer func() {
		_ = ops.Unlock(ctlFile)
		_ = ctlFile.Close()
	}()

	srec, ok, rerr := readSlotRecord(slotsRoot, rec.SlotIndex)
	if rerr != nil {
		return fmt.Errorf("read slot record %d: %w", rec.SlotIndex, rerr)
	}
	// Only kill and vacate the slot if it STILL belongs to this exact session
	// and owner. If the slot was already vacated with a pending cgroup removal
	// for this session, retry retiring that cgroup before returning success.
	if !ok {
		return nil
	}
	curBoot := ops.BootID()
	if srec.Vacated {
		if srec.PendingCgroup != "" && srec.PendingCgroup == rec.Cgroup && isCurrentBoot(srec.BootID, curBoot) {
			if err := retirePendingCgroup(slotsRoot, rec.SlotIndex, &srec, curBoot, ops); err != nil {
				return fmt.Errorf("remove pending cgroup for slot %d: %w", rec.SlotIndex, err)
			}
		}
		return nil
	}
	if srec.Session != rec.Session || srec.OwnerUID != rec.OwnerUID {
		return nil
	}
	slotName := srec.Slot
	if slotName == "" {
		slotName = rec.Slot
	}
	slotUID, slotGID := resolveSlotIDsForStop(rec, srec, ops)
	if slotUID <= 0 || slotGID <= 0 {
		srec.Quarantined = true
		srec.Vacated = false
		srec.QuarantineReason = fmt.Sprintf("cannot resolve slot %s uid/gid", slotName)
		_ = writeSlotRecord(slotsRoot, rec.SlotIndex, srec, ops)
		return fmt.Errorf("cannot resolve slot %s uid/gid to stop processes", slotName)
	}
	cgPath, cgDev, cgIno := activeBootCgroupForStop(srec, rec, curBoot)
	if err := ops.KillSlotProcesses(slotName, slotUID, slotGID, cgPath, cgDev, cgIno); err != nil {
		srec.Quarantined = true
		srec.Vacated = false
		srec.QuarantineReason = err.Error()
		_ = writeSlotRecord(slotsRoot, rec.SlotIndex, srec, ops)
		return fmt.Errorf("kill slot %s processes: %w", slotName, err)
	}
	if cgPath != "" {
		if vacant, reason := ops.CheckCgroupVacancy(cgPath, cgDev, cgIno); !vacant {
			srec.Quarantined = true
			srec.Vacated = false
			srec.QuarantineReason = reason
			_ = writeSlotRecord(slotsRoot, rec.SlotIndex, srec, ops)
			return fmt.Errorf("slot %s cgroup not vacant: %s", slotName, reason)
		}
	}
	if err := markSlotVacated(slotsRoot, rec.SlotIndex, rec.Session, curBoot, ops); err != nil {
		return fmt.Errorf("vacate slot %s: %w", slotName, err)
	}
	return nil
}

func resolveSlotIDsForStop(rec *sessionRecord, srec slotRecord, ops slotLookupOps) (uid, gid int) {
	uid, gid = srec.SlotUID, srec.SlotGID
	if uid <= 0 {
		uid = rec.SlotUID
	}
	if gid <= 0 {
		gid = rec.SlotGID
	}
	slotName := srec.Slot
	if slotName == "" {
		slotName = rec.Slot
	}
	if (uid <= 0 || gid <= 0) && slotName != "" {
		if acct, err := ops.LookupSlot(slotName); err == nil {
			if uid <= 0 {
				uid = acct.UID
			}
			if gid <= 0 {
				gid = acct.GID
			}
		}
	}
	return uid, gid
}

func activeBootCgroupForStop(srec slotRecord, rec *sessionRecord, curBoot string) (string, uint64, uint64) {
	if srec.Cgroup != "" {
		if isCurrentBoot(srec.BootID, curBoot) {
			return srec.Cgroup, srec.CgroupDev, srec.CgroupIno
		}
		return "", 0, 0
	}
	if isCurrentBoot(rec.BootID, curBoot) {
		return rec.Cgroup, rec.CgroupDev, rec.CgroupIno
	}
	return "", 0, 0
}
