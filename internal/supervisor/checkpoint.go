package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	defaultCheckpointCooldown    = 30 * time.Second
	defaultCheckpointFreezeMaxMS = 5000
	checkpointCtlTimeout         = 10 * time.Second
)

func (s *Supervisor) now() time.Time {
	if s.opt.Clock != nil {
		return s.opt.Clock()
	}
	return time.Now()
}

// applyGuestRefs stores the guest's untrusted branch-head claim on the primary
// manifest for checkpoint sidecars and `rewind --list`. Caller holds s.mu.
func (s *Supervisor) applyGuestRefs(ev guest.Event, nowUTC time.Time) {
	if s.ended {
		return
	}
	if s.m.Guest == nil {
		s.m.Guest = &host.GuestClaims{}
	}
	s.m.Guest.Refs = maps.Clone(ev.Refs)
	s.m.LastRefs = maps.Clone(ev.Refs)
	s.m.Guest.UpdatedAt = nowUTC
	s.dirty = true
}

// shouldTriggerCheckpointLocked reports whether a turn_done alert should try
// to take a microvm disk checkpoint (isolation spec 21.2). Caller holds s.mu.
func (s *Supervisor) shouldTriggerCheckpointLocked() bool {
	if s.ended || s.stopping || s.cpClosed || s.m == nil || s.m.Wall == nil {
		return false
	}
	if !isMicroVMDriver(s.m.Wall.Driver) {
		return false
	}
	if s.checkpointLimitLocked() <= 0 {
		return false
	}
	if s.m.Wall.CheckpointsOff != "" && s.opt.ProbeReflinkFunc == nil {
		return false
	}
	return true
}

func (s *Supervisor) checkpointLimitLocked() int {
	if s.m == nil || s.m.Wall == nil {
		return 0
	}
	if s.m.Wall.Checkpoints != nil {
		return *s.m.Wall.Checkpoints
	}
	return api.DefaultCheckpoints
}

// scheduleCheckpointLocked ensures at most one checkpoint goroutine is running
// or queued behind s.forkMu at any time, coalescing repeated turn_done alerts.
// Caller holds s.mu.
func (s *Supervisor) scheduleCheckpointLocked(turnNS int64) {
	if !s.shouldTriggerCheckpointLocked() {
		return
	}
	if s.cpRunning {
		s.cpPending = true
		s.cpPendingTurnNS = turnNS
		return
	}
	s.cpRunning = true
	s.cpWG.Add(1)
	go s.runCheckpointLoop(turnNS)
}

func (s *Supervisor) runCheckpointLoop(turnNS int64) {
	defer s.cpWG.Done()
	for {
		s.runCheckpointOnce(turnNS)
		s.mu.Lock()
		if !s.cpPending || s.ended || s.stopping || s.cpClosed {
			s.cpRunning = false
			s.cpPending = false
			s.mu.Unlock()
			return
		}
		turnNS = s.cpPendingTurnNS
		s.cpPending = false
		s.mu.Unlock()
	}
}

// runCheckpointOnce takes one reflinked microvm disk checkpoint following
// isolation spec 21.2 steps 1–6. Serialised with fork via s.forkMu.
func (s *Supervisor) runCheckpointOnce(turnNS int64) {
	s.forkMu.Lock()
	defer s.forkMu.Unlock()

	now := s.now()
	keep, diskMax, wallLevel, driver, ownAccount, ok := s.prepareCheckpointMeta(now)
	if !ok {
		return
	}
	sessDir := paths.SessionDir(s.id)
	if !s.ensureCheckpointReflink(sessDir, ownAccount) {
		return
	}
	if !s.hasCheckpointDiskRoom(sessDir, diskMax) {
		return
	}
	cpName, freezeDur, saved := s.freezeAndCloneCheckpoint(sessDir, now, turnNS)
	if !saved {
		return
	}

	s.mu.Lock()
	s.lastCheckpoint = now
	pausedCleared := s.m.Wall.CheckpointsPaused != ""
	s.m.Wall.CheckpointsPaused = ""
	s.mu.Unlock()
	if pausedCleared {
		_ = s.saveOrMarkDirty()
	}

	s.log.Info("checkpoint saved", "name", cpName, "duration_ms", freezeDur.Milliseconds(), "turn_ms", turnNS/int64(time.Millisecond))

	// Step 5: keep only the newest sandbox.checkpoints pairs.
	if err := host.PruneSessionCheckpoints(s.id, keep, cpName, ownAccount); err != nil {
		s.log.Warn("checkpoint prune failed", "err", err)
	}

	// Step 6: write trusted audit entry.
	s.audit.Record(AuditEntry{
		Event:   "checkpoint",
		Session: s.id,
		Wall:    wallLevel,
		Driver:  driver,
		Detail:  fmt.Sprintf("name=%s turn_ms=%d duration_ms=%d", cpName, turnNS/int64(time.Millisecond), freezeDur.Milliseconds()),
	})
}

func (s *Supervisor) prepareCheckpointMeta(now time.Time) (keep int, diskMax int64, wallLevel, driver string, ownAccount, ok bool) {
	cooldown := s.opt.CheckpointCooldown
	if cooldown <= 0 {
		cooldown = defaultCheckpointCooldown
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.ended || s.stopping || s.cpClosed || s.m == nil || s.m.Wall == nil || !isMicroVMDriver(s.m.Wall.Driver) {
		return 0, 0, "", "", false, false
	}
	keep = s.checkpointLimitLocked()
	if keep <= 0 {
		return 0, 0, "", "", false, false
	}
	// Step 1: at most one checkpoint in 30 seconds.
	if !s.lastCheckpoint.IsZero() && now.Sub(s.lastCheckpoint) < cooldown {
		return 0, 0, "", "", false, false
	}
	return keep, s.m.Limits.DiskMax, s.m.Wall.Level, s.m.Wall.Driver, s.m.Wall.OwnAccount, true
}

func (s *Supervisor) ensureCheckpointReflink(sessDir string, ownAccount bool) bool {
	s.mu.Lock()
	checked, ok := s.reflinkChecked, s.reflinkOK
	s.mu.Unlock()
	if checked {
		return ok
	}
	probed, fsName := s.probeCheckpointReflinkDir(sessDir, ownAccount)
	s.mu.Lock()
	s.reflinkChecked = true
	s.reflinkOK = probed
	if !probed {
		s.m.Wall.CheckpointsOff = host.CheckpointsOffReason(fsName)
		s.m.Wall.CheckpointsPaused = ""
	}
	s.mu.Unlock()
	if !probed {
		_ = s.saveOrMarkDirty()
		s.log.Info("checkpoints disabled: reflinks unsupported", "fs", fsName)
	}
	return probed
}

func (s *Supervisor) probeCheckpointReflinkDir(sessDir string, ownAccount bool) (bool, string) {
	probeDir := sessDir
	if ownAccount {
		slotDir := filepath.Dir(host.SlotSessionDiskPath(s.id))
		if _, err := os.Stat(slotDir); err == nil {
			probeDir = slotDir
		}
	}
	if s.opt.ProbeReflinkFunc != nil {
		return s.opt.ProbeReflinkFunc(probeDir)
	}
	if ownAccount && probeDir != sessDir {
		// Slot directories under /var/lib/<brand>/vms/<id> are owned by the
		// slot account and may not be writable by the unprivileged supervisor.
		// Only run the write-based FICLONE probe directly when writable; on
		// permission denial, inspect the filesystem type instead of probing
		// the unrelated $HOME session directory.
		f, err := os.CreateTemp(probeDir, ".reflink-access-*")
		if err == nil {
			tmp := f.Name()
			_ = f.Close()
			_ = os.Remove(tmp)
			return host.ProbeDirReflink(probeDir)
		}
		if errors.Is(err, os.ErrPermission) {
			_, fsName := host.ProbeDirReflink(probeDir)
			switch fsName {
			case "btrfs", "xfs":
				return true, fsName
			default:
				return false, fsName
			}
		}
	}
	return host.ProbeDirReflink(probeDir)
}

func (s *Supervisor) hasCheckpointDiskRoom(sessDir string, diskMax int64) bool {
	if diskMax <= 0 {
		diskMax = host.DefaultMicroVMDiskMax
	}
	checkDir := func(dir string) bool {
		if avail, _, ok := s.diskUsage(dir); ok && avail < diskMax {
			s.setCheckpointsPaused("low disk")
			s.log.Warn("checkpoint skipped: low disk", "dir", dir, "avail_bytes", avail, "disk_max_bytes", diskMax)
			return false
		}
		return true
	}
	if !checkDir(sessDir) {
		return false
	}
	s.mu.Lock()
	ownAccount := s.m != nil && s.m.Wall != nil && s.m.Wall.OwnAccount
	s.mu.Unlock()
	if ownAccount {
		slotDir := filepath.Dir(host.SlotSessionDiskPath(s.id))
		if _, err := os.Stat(slotDir); err == nil && !checkDir(slotDir) {
			return false
		}
	}
	return true
}

func (s *Supervisor) freezeAndCloneCheckpoint(sessDir string, now time.Time, turnNS int64) (string, time.Duration, bool) {
	s.mu.Lock()
	ownAccount := s.m != nil && s.m.Wall != nil && s.m.Wall.OwnAccount
	s.mu.Unlock()

	diskPath := paths.SessionDisk(s.id)
	if !ownAccount {
		if _, err := os.Stat(diskPath); err != nil {
			s.log.Warn("checkpoint skipped: session disk missing", "err", err)
			return "", 0, false
		}
	}
	cpDir := paths.CheckpointsDir(s.id)
	if err := paths.EnsurePrivateDir(cpDir); err != nil {
		s.log.Warn("checkpoint skipped: create checkpoints dir", "err", err)
		return "", 0, false
	}

	freezeMaxMS := s.opt.CheckpointFreezeMaxMS
	if freezeMaxMS <= 0 {
		freezeMaxMS = defaultCheckpointFreezeMaxMS
	}
	freezeStart := s.now()
	cpCtx, cpCancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cpCancel()
	freezeCtx, freezeCancel := context.WithTimeout(cpCtx, checkpointCtlTimeout)
	resp, err := s.ctlCall(freezeCtx, "freeze", guest.FreezeReq{MaxMS: freezeMaxMS})
	freezeCancel()
	if err != nil || !resp.OK {
		s.log.Warn("checkpoint skipped: freeze failed", "err", err)
		return "", 0, false
	}
	thawed := false
	thaw := func() {
		if thawed {
			return
		}
		thawed = true
		tctx, tcancel := context.WithTimeout(context.Background(), checkpointCtlTimeout)
		_, _ = s.ctlCall(tctx, "thaw", map[string]any{})
		tcancel()
	}
	defer thaw()

	renewStop, renewErr := s.startFreezeRenewer(cpCtx, freezeMaxMS, cpCancel)
	defer renewStop()

	cpName, cpTime := host.NextCheckpointName(s.id, now)
	finalDisk, ok := s.cloneCheckpointDisk(cpCtx, sessDir, cpDir, diskPath, cpName, ownAccount)
	renewStop()
	if !ok {
		return "", 0, false
	}
	if rerr := renewErr(); rerr != nil {
		if finalDisk != "" {
			_ = os.Remove(finalDisk)
		}
		s.log.Warn("checkpoint discarded: freeze renewal failed", "err", rerr)
		return "", 0, false
	}
	rec := s.buildCheckpointRecord(cpName, cpTime, turnNS)
	if err := host.WriteCheckpointRecord(host.CheckpointJSONPath(s.id, cpName), rec); err != nil {
		if finalDisk != "" {
			_ = os.Remove(finalDisk)
		}
		s.log.Warn("checkpoint failed: write metadata", "err", err)
		return "", 0, false
	}
	thaw()
	return cpName, s.now().Sub(freezeStart), true
}

func (s *Supervisor) cloneCheckpointDisk(ctx context.Context, sessDir, cpDir, diskPath, cpName string, ownAccount bool) (string, bool) {
	if ownAccount {
		err := host.LauncherCopy(ctx, s.id, s.id+"/checkpoints/"+cpName)
		if err != nil {
			s.log.Warn("checkpoint failed: launcher copy", "err", err)
			return "", false
		}
		return host.SlotCheckpointDiskPath(s.id, cpName), true
	}
	tmpDisk := filepath.Join(cpDir, ".tmp-"+cpName+".disk")
	cloneFn := s.opt.CloneFileFunc
	if cloneFn == nil {
		cloneFn = host.CloneFileStrict
	}
	cloned, cerr := cloneFn(tmpDisk, diskPath)
	if cerr != nil {
		_ = os.Remove(tmpDisk)
		s.log.Warn("checkpoint failed: clone disk", "err", cerr)
		return "", false
	}
	if !cloned {
		_ = os.Remove(tmpDisk)
		s.disableCheckpointsAfterCloneRefusal(sessDir)
		return "", false
	}
	finalDisk := host.CheckpointDiskPath(s.id, cpName)
	if err := os.Rename(tmpDisk, finalDisk); err != nil {
		_ = os.Remove(tmpDisk)
		s.log.Warn("checkpoint failed: commit disk", "err", err)
		return "", false
	}
	return finalDisk, true
}

func (s *Supervisor) disableCheckpointsAfterCloneRefusal(sessDir string) {
	probeFn := s.opt.ProbeReflinkFunc
	if probeFn == nil {
		probeFn = host.ProbeDirReflink
	}
	_, fsName := probeFn(sessDir)
	s.mu.Lock()
	s.reflinkOK = false
	s.m.Wall.CheckpointsOff = host.CheckpointsOffReason(fsName)
	s.m.Wall.CheckpointsPaused = ""
	s.mu.Unlock()
	_ = s.saveOrMarkDirty()
	s.log.Info("checkpoints disabled: FICLONE refused", "fs", fsName)
}

func (s *Supervisor) setCheckpointsPaused(reason string) {
	s.mu.Lock()
	changed := s.m != nil && s.m.Wall != nil && s.m.Wall.CheckpointsPaused != reason
	if changed {
		s.m.Wall.CheckpointsPaused = reason
	}
	s.mu.Unlock()
	if changed {
		_ = s.saveOrMarkDirty()
	}
}

func (s *Supervisor) buildCheckpointRecord(name string, createdAt time.Time, turnNS int64) host.CheckpointRecord {
	s.mu.Lock()
	defer s.mu.Unlock()

	var refs map[string]string
	if s.m != nil && s.m.Guest != nil && len(s.m.Guest.Refs) > 0 {
		refs = maps.Clone(s.m.Guest.Refs)
	}
	agents := make(map[string]host.CheckpointAgentState, len(s.sessions))
	for id, sess := range s.sessions {
		if sess == nil || sess.m == nil {
			continue
		}
		agents[id] = host.CheckpointAgentState{
			AgentSessionID: sess.m.Agent.AgentSessionID,
			IDSource:       sess.m.Agent.IDSource,
		}
	}
	if _, ok := agents[s.id]; !ok && s.m != nil {
		agents[s.id] = host.CheckpointAgentState{
			AgentSessionID: s.m.Agent.AgentSessionID,
			IDSource:       s.m.Agent.IDSource,
		}
	}
	return host.CheckpointRecord{
		Name:          name,
		CreatedAt:     createdAt,
		TurnNS:        turnNS,
		Refs:          refs,
		AgentSessions: agents,
	}
}

// handleRefs asks guest init for fresh workspace branch heads over ctl so
// `rewind --list` and `rewind` confirmation see current commits immediately.
func (s *Supervisor) handleRefs(w *proto.Writer, req proto.Request) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var refs map[string]string
	if resp, err := s.ctlCall(ctx, "refs", nil); err == nil && resp.OK && len(resp.Result) > 0 {
		var rr guest.RefsResp
		if json.Unmarshal(resp.Result, &rr) == nil {
			refs = cleanRefs(rr.Refs)
		}
	}
	if len(refs) > 0 {
		s.mu.Lock()
		s.applyGuestRefs(guest.Event{Refs: refs}, s.now().UTC())
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		if s.m != nil && s.m.Guest != nil && len(s.m.Guest.Refs) > 0 {
			refs = maps.Clone(s.m.Guest.Refs)
		} else if s.m != nil && len(s.m.LastRefs) > 0 {
			refs = maps.Clone(s.m.LastRefs)
		}
		s.mu.Unlock()
	}
	res, _ := json.Marshal(guest.RefsResp{Refs: refs})
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
}
