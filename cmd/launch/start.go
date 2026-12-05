package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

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

	_, hasExisting, errRespVal := checkStartSessionRecord(cfg, req.Session, caller, ops)
	if errRespVal != nil {
		return *errRespVal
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

	// Record ownership BEFORE creating vms/<id>/ so a subsequent failure never
	// leaves an unowned directory that destroy refuses or another user reclaims
	// (isolation spec 21.9).
	if !hasExisting {
		initRec := sessionRecord{
			Session:   req.Session,
			OwnerUID:  caller.UID,
			OwnerGID:  caller.GID,
			SlotIndex: -1,
		}
		if err := writeSessionRecord(cfg.sessionsDir(), req.Session, initRec, ops); err != nil {
			return errResp(fmt.Sprintf("write initial session record: %v", err))
		}
	}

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
		return startCgroupCleanupError("open slots dir", err, ops, cgPath, cgDev, cgIno)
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
		return rollbackSlotRecordWriteFailure(slotsRoot, lease.index, srec, err, ops)
	}

	pid, err := ops.StartJailedVMM(params, lease)
	if err != nil {
		abortStartedSlot(slotsRoot, lease, srec, ops)
		return errCodeResp("launcher_refused", err.Error())
	}
	started = true

	srec.PID = pid
	if err := writeSlotRecord(slotsRoot, lease.index, srec, ops); err != nil {
		started = false
		abortStartedSlot(slotsRoot, lease, srec, ops)
		return errResp(fmt.Sprintf("update slot record with pid: %v", err))
	}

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
		started = false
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
	_ = vacateSlotAndRemoveCgroup(slotsRoot, lease.index, srec, srec.BootID, ops)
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

	existing, hasExisting, errRespVal := checkStartSessionRecord(cfg, req.Session, caller, ops)
	if errRespVal != nil {
		return *errRespVal
	}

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
	if err := ops.DirFSync(vmsRoot); err != nil {
		return errResp(fmt.Sprintf("fsync vms dir: %v", err))
	}

	return response{
		OK:     true,
		VMsDir: filepath.Join(cfg.vmsDir(), req.Session),
	}
}

func checkStartSessionRecord(cfg Config, session string, caller callerIdentity, ops runtimeOps) (sessionRecord, bool, *response) {
	existing, hasExisting, err := readSessionRecord(cfg.sessionsDir(), session)
	if err != nil {
		r := errResp(fmt.Sprintf("read session record %s: %v", session, err))
		return sessionRecord{}, false, &r
	}
	if hasExisting && existing.OwnerUID != caller.UID {
		r := errCodeResp("launcher_refused", fmt.Sprintf("session %s belongs to another user", session))
		return sessionRecord{}, false, &r
	}
	if hasExisting {
		if err := ensurePriorSlotInactive(cfg.slotsDir(), existing, cfg.lockTimeout(), ops); err != nil {
			r := errCodeResp("launcher_refused", err.Error())
			return sessionRecord{}, false, &r
		}
	}
	return existing, hasExisting, nil
}

// rollbackSlotRecordWriteFailure cleans up after writeSlotRecord fails during
// start. Because writeFileAtomicInRoot may fail on DirFSync after Rename has
// already published the unvacated record, only remove the cgroup directly when
// the on-disk record does not point to srec's cgroup; otherwise retain the
// cgroup unless a vacated record with pending cleanup is durably committed.
func rollbackSlotRecordWriteFailure(slotsRoot *os.Root, idx int, srec slotRecord, writeErr error, ops runtimeOps) response {
	cur, ok, rerr := readSlotRecord(slotsRoot, idx)
	published := rerr != nil || (ok && !cur.Vacated &&
		cur.Cgroup == srec.Cgroup && cur.CgroupDev == srec.CgroupDev && cur.CgroupIno == srec.CgroupIno &&
		cur.BootID == srec.BootID)
	if !published {
		return startCgroupCleanupError("write slot record", writeErr, ops, srec.Cgroup, srec.CgroupDev, srec.CgroupIno)
	}
	if verr := vacateSlotAndRemoveCgroup(slotsRoot, idx, srec, srec.BootID, ops); verr != nil {
		return errResp(fmt.Sprintf("write slot record: %v (vacate slot: %v)", writeErr, verr))
	}
	return errResp(fmt.Sprintf("write slot record: %v", writeErr))
}

func startCgroupCleanupError(prefix string, err error, ops cgroupOps, cgPath string, cgDev, cgIno uint64) response {
	if rerr := ops.RemoveCgroup(cgPath, cgDev, cgIno); rerr != nil {
		return errResp(fmt.Sprintf("%s: %v (remove cgroup: %v)", prefix, err, rerr))
	}
	return errResp(fmt.Sprintf("%s: %v", prefix, err))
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
