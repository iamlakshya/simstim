package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/wall/nitro"
)

func handleStart(cfg Config, req startRequest) response {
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

	existing, hasExisting, err := readSessionRecord(cfg.sessionsDir(), req.Session)
	if err != nil {
		return errResp(fmt.Sprintf("read session record %s: %v", req.Session, err))
	}
	if hasExisting && existing.OwnerUID != caller.UID {
		return errCodeResp("launcher_refused", fmt.Sprintf("session %s belongs to another user", req.Session))
	}
	if hasExisting && existing.Slot != "" && existing.SlotIndex >= 0 && sessionSlotStillRunning(cfg.slotsDir(), existing.SlotIndex, req.Session, ops) {
		return errCodeResp("launcher_refused", fmt.Sprintf("session %s is already running in slot %s", req.Session, existing.Slot))
	}

	unlockStore, err := lockStore(cfg.storeDir(), false, cfg.lockTimeout(), ops)
	if err != nil {
		return errResp(err.Error())
	}
	defer unlockStore()

	vmmPath, kernelPath, toolsPath, imagePath, agentsPath, err := verifyStoreFiles(cfg.storeDir(), req)
	if err != nil {
		return errCodeResp("launcher_refused", err.Error())
	}

	lease, err := acquireSlot(cfg, ops)
	if err != nil {
		var se *slotAcquireError
		if errors.As(err, &se) {
			return errCodeResp(se.code, se.msg)
		}
		return errCodeResp("launcher_refused", err.Error())
	}
	started := false
	defer func() {
		if !started {
			lease.release()
		} else {
			lease.releaseControlLock()
		}
	}()

	vmsDir := cfg.vmsDir()
	sessionDir := filepath.Join(vmsDir, req.Session)
	diskPath := filepath.Join(sessionDir, "session.disk")
	stagingDir := filepath.Join(cfg.storeDir(), "incoming")
	if err := prepareSessionVMDir(vmsDir, stagingDir, req.Session, req.DiskMaxGiB<<30, lease.acct.UID, caller.GID, ops); err != nil {
		return errResp(fmt.Sprintf("prepare vm dir %s: %v", req.Session, err))
	}

	bootID := ops.BootID()
	cgPath, cgDev, cgIno, err := ops.EnsureSubCgroup(lease.acct.Name, req.Session)
	if err != nil {
		return errCodeResp("launcher_refused", fmt.Sprintf("create slot cgroup: %v", err))
	}
	configName := "fc.json"
	if req.Driver == nitro.DriverName {
		configName = "nitro-fc.json"
	}
	slotsDir := cfg.slotsDir()

	params := vmmLaunchParams{
		Session:    req.Session,
		Slot:       lease.acct,
		SlotIndex:  lease.index,
		SlotsDir:   slotsDir,
		CallerGID:  caller.GID,
		Driver:     req.Driver,
		VMMPath:    vmmPath,
		KernelPath: kernelPath,
		ToolsPath:  toolsPath,
		ImagePath:  imagePath,
		AgentsPath: agentsPath,
		VMsDir:     vmsDir,
		SessionDir: sessionDir,
		APISocket:  filepath.Join(sessionDir, "vmm.sock"),
		VsockSock:  filepath.Join(sessionDir, "vsock.sock"),
		DiskPath:   diskPath,
		ConfigPath: filepath.Join(slotsDir, slotRunDirName(lease.index), configName),
		CgroupPath: cgPath,
		CgroupDev:  cgDev,
		CgroupIno:  cgIno,
		Req:        req,
	}

	// Write slot record before starting the VMM so a crash leaves a traceable
	// allocation record for ADR 0043's vacancy/quarantine check.
	slotsRoot, err := os.OpenRoot(slotsDir)
	if err != nil {
		ops.RemoveCgroup(cgPath, cgDev, cgIno)
		return errResp(fmt.Sprintf("open slots dir: %v", err))
	}
	defer slotsRoot.Close()

	srec := slotRecord{
		Slot:      lease.acct.Name,
		Index:     lease.index,
		Session:   req.Session,
		OwnerUID:  caller.UID,
		SlotUID:   lease.acct.UID,
		SlotGID:   lease.acct.GID,
		Cgroup:    cgPath,
		CgroupDev: cgDev,
		CgroupIno: cgIno,
		BootID:    bootID,
	}
	if err := writeSlotRecord(slotsRoot, lease.index, srec, ops); err != nil {
		ops.RemoveCgroup(cgPath, cgDev, cgIno)
		return errResp(fmt.Sprintf("write slot record: %v", err))
	}

	pid, err := ops.StartJailedVMM(params, lease)
	if err != nil {
		abortStartedSlot(slotsRoot, lease, srec, ops)
		return errCodeResp("launcher_refused", err.Error())
	}
	started = true

	srec.PID = pid
	_ = writeSlotRecord(slotsRoot, lease.index, srec, ops)

	digests := dedupeStrings([]string{req.VMM, req.Kernel, req.Tools, req.Image, req.Agents})
	sessRec := sessionRecord{
		Session:   req.Session,
		OwnerUID:  caller.UID,
		OwnerGID:  caller.GID,
		Slot:      lease.acct.Name,
		SlotIndex: lease.index,
		SlotUID:   lease.acct.UID,
		SlotGID:   lease.acct.GID,
		PID:       pid,
		Cgroup:    cgPath,
		CgroupDev: cgDev,
		CgroupIno: cgIno,
		BootID:    bootID,
		Digests:   digests,
	}
	if err := writeSessionRecord(cfg.sessionsDir(), req.Session, sessRec, ops); err != nil {
		abortStartedSlot(slotsRoot, lease, srec, ops)
		return errResp(fmt.Sprintf("write session record: %v", err))
	}

	return response{
		OK:     true,
		Slot:   lease.acct.Name,
		PID:    pid,
		VMsDir: sessionDir,
		Cgroup: cgPath,
	}
}

func abortStartedSlot(slotsRoot *os.Root, lease *slotLease, srec slotRecord, ops runtimeOps) {
	kerr := ops.KillSlotProcesses(lease.acct.Name, lease.acct.UID, lease.acct.GID, srec.Cgroup, srec.CgroupDev, srec.CgroupIno)
	vacant, reason := true, ""
	if srec.Cgroup != "" {
		vacant, reason = ops.CheckCgroupVacancy(srec.Cgroup, srec.CgroupDev, srec.CgroupIno)
	}
	if kerr != nil || !vacant {
		srec.Quarantined = true
		srec.Vacated = false
		if kerr != nil {
			srec.QuarantineReason = kerr.Error()
		} else {
			srec.QuarantineReason = reason
		}
		_ = writeSlotRecord(slotsRoot, lease.index, srec, ops)
		return
	}
	cgPath, cgDev, cgIno := srec.Cgroup, srec.CgroupDev, srec.CgroupIno
	srec.Session = ""
	srec.OwnerUID = 0
	srec.PID = 0
	srec.Cgroup = ""
	srec.CgroupDev = 0
	srec.CgroupIno = 0
	srec.Vacated = true
	if err := writeSlotRecord(slotsRoot, lease.index, srec, ops); err == nil {
		cleanupSlotRunConfig(slotsRoot, lease.index)
		ops.RemoveCgroup(cgPath, cgDev, cgIno)
	}
}

// handlePrepare creates vms/<id>/ (02770 owner:callerGID) and records session
// ownership so the unprivileged login user can place a seeded ext4 disk into
// vms/<id>/session.disk before the first start without exposing private user
// files in the shared store (isolation spec 21.9).
func handlePrepare(cfg Config, req sessionRequest) response {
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

	existing, hasExisting, err := readSessionRecord(cfg.sessionsDir(), req.Session)
	if err != nil {
		return errResp(fmt.Sprintf("read session record %s: %v", req.Session, err))
	}
	if hasExisting && existing.OwnerUID != caller.UID {
		return errCodeResp("launcher_refused", fmt.Sprintf("session %s belongs to another user", req.Session))
	}
	if hasExisting && existing.Slot != "" && existing.SlotIndex >= 0 && sessionSlotStillRunning(cfg.slotsDir(), existing.SlotIndex, req.Session, ops) {
		return errCodeResp("launcher_refused", fmt.Sprintf("session %s is already running in slot %s", req.Session, existing.Slot))
	}

	vmsRoot, err := os.OpenRoot(cfg.vmsDir())
	if err != nil {
		return errResp(fmt.Sprintf("open vms dir: %v", err))
	}
	defer vmsRoot.Close()

	dirUID := 0
	if hasExisting && existing.SlotUID > 0 {
		dirUID = existing.SlotUID
	}
	sessRoot, err := ensureSubdirInRoot(vmsRoot, req.Session, dirUID, caller.GID, ops)
	if err != nil {
		return errResp(fmt.Sprintf("prepare vm dir %s: %v", req.Session, err))
	}
	_ = sessRoot.Close()
	ops.DirFSync(vmsRoot)

	if !hasExisting {
		newRec := sessionRecord{
			Session:   req.Session,
			OwnerUID:  caller.UID,
			OwnerGID:  caller.GID,
			SlotIndex: -1,
		}
		if err := writeSessionRecord(cfg.sessionsDir(), req.Session, newRec, ops); err != nil {
			return errResp(fmt.Sprintf("write session record: %v", err))
		}
	}

	return response{
		OK:     true,
		VMsDir: filepath.Join(cfg.vmsDir(), req.Session),
	}
}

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
	ops.DirFSync(vmsRoot)

	// Remove session JSON and lock while still holding the session lock fd so
	// lockSession's inode verification serialises any concurrent waiter.
	if err := lock.root.Remove(req.Session + ".json"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errResp(fmt.Sprintf("remove session record %s: %v", req.Session, err))
	}
	_ = lock.root.Remove(req.Session + ".lock")
	ops.DirFSync(lock.root)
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
	// and owner. If the VMM exited earlier and another session already
	// reclaimed the slot, leave that newer occupant untouched.
	if !ok || srec.Vacated || srec.Session != rec.Session || srec.OwnerUID != rec.OwnerUID {
		return nil
	}
	slotUID, slotGID := resolveSlotIDsForStop(rec, srec, ops)
	curBoot := ops.BootID()
	cgPath, cgDev, cgIno := activeBootCgroup(rec, curBoot)
	if slotUID > 0 {
		if err := ops.KillSlotProcesses(rec.Slot, slotUID, slotGID, cgPath, cgDev, cgIno); err != nil {
			srec.Quarantined = true
			srec.Vacated = false
			srec.QuarantineReason = err.Error()
			_ = writeSlotRecord(slotsRoot, rec.SlotIndex, srec, ops)
			return fmt.Errorf("kill slot %s processes: %w", rec.Slot, err)
		}
	}
	if cgPath != "" {
		if vacant, reason := ops.CheckCgroupVacancy(cgPath, cgDev, cgIno); !vacant {
			srec.Quarantined = true
			srec.Vacated = false
			srec.QuarantineReason = reason
			_ = writeSlotRecord(slotsRoot, rec.SlotIndex, srec, ops)
			return fmt.Errorf("slot %s cgroup not vacant: %s", rec.Slot, reason)
		}
	}
	if err := markSlotVacated(slotsRoot, rec.SlotIndex, rec.Session, curBoot, ops); err != nil {
		return fmt.Errorf("vacate slot %s: %w", rec.Slot, err)
	}
	return nil
}

func resolveSlotIDsForStop(rec *sessionRecord, srec slotRecord, ops runtimeOps) (uid, gid int) {
	uid, gid = rec.SlotUID, rec.SlotGID
	if uid <= 0 {
		uid = srec.SlotUID
	}
	if gid <= 0 {
		gid = srec.SlotGID
	}
	if (uid <= 0 || gid <= 0) && rec.Slot != "" {
		if acct, err := ops.LookupSlot(rec.Slot); err == nil {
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

func activeBootCgroup(rec *sessionRecord, curBoot string) (string, uint64, uint64) {
	if curBoot == "" || rec.BootID == "" || rec.BootID == curBoot {
		return rec.Cgroup, rec.CgroupDev, rec.CgroupIno
	}
	return "", 0, 0
}

func sessionSlotStillRunning(slotsDir string, idx int, sessionID string, ops runtimeOps) bool {
	root, err := os.OpenRoot(slotsDir)
	if err != nil {
		return false
	}
	defer root.Close()
	rec, ok, err := readSlotRecord(root, idx)
	if err != nil || !ok || rec.Vacated || rec.Session != sessionID {
		return false
	}
	f, err := root.Open(slotLockFileName(idx))
	if err != nil {
		return false
	}
	defer f.Close()
	if err := ops.Flock(f, true, true); err != nil {
		return true
	}
	_ = ops.Unlock(f)
	return false
}

func dedupeStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
