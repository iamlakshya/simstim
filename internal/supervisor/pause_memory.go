package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	pausePrepareTimeout     = 15 * time.Second
	pauseSnapshotTimeout    = 60 * time.Second
	minMemorySnapshotBuffer = 64 << 20 // 64 MiB extra disk headroom beyond guest RAM
)

// pausePrepareTimeoutForTest overrides pausePrepareTimeout in unit tests.
var pausePrepareTimeoutForTest time.Duration

func effectivePausePrepareTimeout() time.Duration {
	if pausePrepareTimeoutForTest > 0 {
		return pausePrepareTimeoutForTest
	}
	return pausePrepareTimeout
}

// memorySnapshotSandbox is implemented by microvm drivers (Cloud Hypervisor and
// Firecracker) that can pause vCPUs, dump guest memory to disk, and shut down
// the VMM cleanly without waking the guest (decision 0067, DX 17).
type memorySnapshotSandbox interface {
	PauseAndSnapshot(ctx context.Context, destDir string) error
	ResumeVM(ctx context.Context) error
	ShutdownVMM(ctx context.Context) error
}

// memorySnapshotMetaProvider supplies driver-specific runtime metadata stored
// in paths.MemorySnapshotMeta so restore can detect runtime or image drift.
type memorySnapshotMetaProvider interface {
	SnapshotMeta(m *host.Manifest) host.MemorySnapshotMeta
}

func (s *Supervisor) shouldIdleKeepMemoryLocked() bool {
	if s.m == nil || s.m.Wall == nil || !isMicroVMDriver(s.m.Wall.Driver) {
		return false
	}
	if _, ok := s.sb.(memorySnapshotSandbox); !ok {
		return false
	}
	if s.m.Wall.IdleKeepMemory != nil {
		return *s.m.Wall.IdleKeepMemory
	}
	return true
}

func (s *Supervisor) hasMemorySnapshotRoom(sessDir string, memBytes int64) (avail, need int64, ok bool) {
	if memBytes <= 0 {
		memBytes = 1 << 30
	}
	avail, total, known := s.diskUsage(sessDir)
	if !known || total <= 0 {
		return avail, memBytes, true
	}
	reserve := max(total*int64(defaultDiskFreePercent)/100, minMemorySnapshotBuffer)
	need = memBytes + reserve
	return avail, need, avail >= need
}

func (s *Supervisor) handleStopRequest(w *proto.Writer, req proto.Request) {
	var args api.StopArgs
	if len(req.Args) > 0 {
		_ = json.Unmarshal(req.Args, &args)
	}
	if args.KeepMemory {
		s.handleStopKeepMemory(w, req)
		return
	}
	res, _ := json.Marshal(map[string]bool{"stopped": true})
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
	s.requestStopKind(stopKindStop, "stopped by request", false)
}

func (s *Supervisor) handleStopKeepMemory(w *proto.Writer, req proto.Request) {
	reply := func(v any, perr *proto.Error) {
		resp := proto.Response{ID: req.ID, OK: perr == nil, Error: perr}
		if v != nil {
			resp.Result, _ = json.Marshal(v)
		}
		_ = w.WriteJSON(proto.TResponse, resp)
	}
	if perr := s.prepareMemorySnapshot(false); perr != nil {
		reply(nil, perr)
		return
	}
	reply(map[string]bool{"stopped": true, "memory_kept": true}, nil)
	s.requestStopKind(stopKindPauseMemory, "stopped with memory kept", false)
}

func (s *Supervisor) runIdlePauseMemory(after time.Duration) {
	defer s.cpWG.Done()
	defer s.idlePauseBusy.Store(false)
	if perr := s.prepareMemorySnapshot(true); perr != nil {
		s.mu.Lock()
		ended := s.ended || s.stopping
		s.mu.Unlock()
		if ended || perr.Code == "client_attached" {
			return
		}
		s.log.Warn("idle_stop memory snapshot failed; falling back to cold stop", "code", perr.Code, "err", perr.Message)
		s.requestStopKind(stopKindIdleStop, "idle for "+after.String(), true)
		return
	}
	s.requestStopKind(stopKindIdlePauseMemory, "idle for "+after.String()+" (memory kept)", true)
}

func (s *Supervisor) beginMemoryPause(forIdle bool, sessDir string) (host.Manifest, *proto.Error) {
	s.mu.Lock()
	if perr := s.canStartMemoryPauseLocked(forIdle); perr != nil {
		s.mu.Unlock()
		return host.Manifest{}, perr
	}
	memBytes := s.m.Limits.MemoryMax
	snapM := snapshotManifest(s.m)
	s.mu.Unlock()

	if avail, need, hasRoom := s.hasMemorySnapshotRoom(sessDir, memBytes); !hasRoom {
		return host.Manifest{}, &proto.Error{
			Code:    "disk_full",
			Message: fmt.Sprintf("not enough free disk space to save microvm memory (%d MiB free, need %d MiB)", avail>>20, need>>20),
			Hint:    "Free disk space on the host, or run stop without --keep-memory.",
		}
	}

	s.mu.Lock()
	if perr := s.canStartMemoryPauseLocked(forIdle); perr != nil {
		s.mu.Unlock()
		return host.Manifest{}, perr
	}
	s.pausing = true
	s.mu.Unlock()
	return snapM, nil
}

func (s *Supervisor) canStartMemoryPauseLocked(forIdle bool) *proto.Error {
	if s.ended || s.stopping || s.pausing {
		return &proto.Error{Code: "sandbox_stopped", Message: "the sandbox is already stopping", Hint: "Check ls for the session state."}
	}
	if forIdle && s.attached.Load() > 0 {
		return &proto.Error{Code: "client_attached", Message: "a client attached before idle pause", Hint: "Try again when idle."}
	}
	return nil
}

func (s *Supervisor) clearPausingState() {
	s.mu.Lock()
	s.pausing = false
	s.lastHB = time.Now()
	fireMaxRun := s.maxRunPending && !s.ended && !s.stopping
	s.maxRunPending = false
	s.mu.Unlock()
	if fireMaxRun {
		s.requestStopKind(stopKindMaxRun, "max_run", true)
	}
}

// prepareMemorySnapshot serialises with checkpoints and forks, verifies disk
// room, prepares guest init, pauses the VMM, writes the snapshot atomically,
// and marks s.stopping so no concurrent tick races teardown. On any error, the
// VM and guest filesystem are thawed/resumed so the running session is intact.
func (s *Supervisor) prepareMemorySnapshot(forIdle bool) *proto.Error {
	snapSB, ok := s.sb.(memorySnapshotSandbox)
	if !ok {
		return &proto.Error{
			Code:    "keep_memory_wall",
			Message: "keeping memory on stop needs a microvm sandbox",
			Hint:    "Run stop without --keep-memory, or use --wall microvm.",
		}
	}

	s.forkMu.Lock()
	defer s.forkMu.Unlock()

	sessDir := paths.SessionDir(s.id)
	snapM, perr := s.beginMemoryPause(forIdle, sessDir)
	if perr != nil {
		return perr
	}

	failRecovery := func(stage string, recErr error) {
		s.log.Error("memory pause rollback failed; stopping sandbox", "stage", stage, "err", recErr)
		s.audit.Record(AuditEntry{
			Event:   "pause_memory_rollback_failed",
			Session: s.id,
			Detail:  api.CleanText(stage+": "+recErr.Error(), maxDetailRunes),
		})
		s.mu.Lock()
		// Keep s.pausing set and mark s.stopping so no tick or RPC treats a
		// potentially paused VM or frozen guest filesystem as running.
		s.stopping = true
		s.maxRunPending = false
		s.mu.Unlock()
		s.requestStopKind(stopKindStop, "memory pause rollback failed ("+stage+")", true)
	}

	rollbackGuest := func() error {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		cresp, cerr := s.ctlCall(cctx, "cancel_pause", map[string]any{})
		ccancel()
		if cerr != nil {
			failRecovery("cancel_pause", cerr)
			return cerr
		}
		if !cresp.OK {
			msg := "guest init refused cancel_pause"
			if cresp.Error != nil && cresp.Error.Message != "" {
				msg = cresp.Error.Message
			}
			rerr := errors.New(msg)
			failRecovery("cancel_pause", rerr)
			return rerr
		}
		s.clearPausingState()
		return nil
	}

	rollbackVMAndGuest := func() error {
		rctx, rcancel := context.WithTimeout(context.Background(), 5*time.Second)
		rerr := snapSB.ResumeVM(rctx)
		rcancel()
		if rerr != nil {
			failRecovery("resume_vm", rerr)
			return rerr
		}
		return rollbackGuest()
	}

	recoveryErr := func(primary string, recErr error, defaultHint string) *proto.Error {
		if recErr != nil {
			return &proto.Error{
				Code:    "keep_memory_failed",
				Message: fmt.Sprintf("%s (recovery failed: %v; stopping sandbox)", primary, recErr),
				Hint:    "Check ls and resume the sandbox once it finishes stopping.",
			}
		}
		return &proto.Error{Code: "keep_memory_failed", Message: primary, Hint: defaultHint}
	}

	prepCtx, prepCancel := context.WithTimeout(context.Background(), effectivePausePrepareTimeout())
	resp, err := s.ctlCall(prepCtx, "prepare_pause", guest.PauseReq{FreezeMaxMS: 60000})
	prepCancel()
	if err != nil {
		// An ambiguous transport/timeout error may mean guest init already
		// froze filesystems and entered paused-link mode; send cancel_pause
		// and clear pausing only after confirmed recovery.
		recErr := rollbackGuest()
		return recoveryErr("guest init did not prepare pause: "+err.Error(), recErr, "Run stop without --keep-memory if the session cannot pause.")
	}
	if !resp.OK {
		s.clearPausingState()
		msg := "guest init refused pause"
		if resp.Error != nil && resp.Error.Message != "" {
			msg = resp.Error.Message
		}
		return &proto.Error{Code: "keep_memory_failed", Message: msg, Hint: "Run stop without --keep-memory if the session cannot pause."}
	}

	if err := paths.EnsurePrivateDir(sessDir); err != nil {
		recErr := rollbackGuest()
		return recoveryErr(err.Error(), recErr, "Check session folder permissions on the host.")
	}
	tmpDir, err := os.MkdirTemp(sessDir, ".memory-tmp-*")
	if err != nil {
		recErr := rollbackGuest()
		return recoveryErr(err.Error(), recErr, "Check disk space and permissions on the host.")
	}

	snapCtx, snapCancel := context.WithTimeout(context.Background(), pauseSnapshotTimeout)
	snapErr := snapSB.PauseAndSnapshot(snapCtx, tmpDir)
	snapCancel()
	if snapErr != nil {
		_ = os.RemoveAll(tmpDir)
		recErr := rollbackVMAndGuest()
		return recoveryErr(snapErr.Error(), recErr, "Run stop without --keep-memory, or check the supervisor log.")
	}

	meta := s.buildMemorySnapshotMeta(&snapM)
	if err := host.InstallMemorySnapshot(s.id, tmpDir, meta); err != nil {
		_ = os.RemoveAll(tmpDir)
		recErr := rollbackVMAndGuest()
		return recoveryErr(err.Error(), recErr, "Check disk space and permissions on the host.")
	}

	s.mu.Lock()
	s.pausing = false
	s.stopping = true
	s.maxRunPending = false
	s.mu.Unlock()
	return nil
}

func (s *Supervisor) buildMemorySnapshotMeta(m *host.Manifest) host.MemorySnapshotMeta {
	if mp, ok := s.sb.(memorySnapshotMetaProvider); ok {
		meta := mp.SnapshotMeta(m)
		if meta.Version == 0 {
			meta.Version = host.MemorySnapshotSchemaVersion
		}
		if meta.PausedAt.IsZero() {
			meta.PausedAt = time.Now().UTC()
		}
		return meta
	}
	cpus, mem, _ := resolveMicroVMLimits(m.Limits)
	meta := host.MemorySnapshotMeta{
		Version:      host.MemorySnapshotSchemaVersion,
		CPUs:         cpus,
		MemoryBytes:  mem,
		AgentsDigest: m.Agents,
		VsockSocket:  paths.VsockSocket(s.id),
		PausedAt:     time.Now().UTC(),
	}
	if m.Wall != nil {
		meta.Driver = m.Wall.Driver
		meta.VMMVersion = m.Wall.Version
		meta.Runtime = m.Wall.Runtime
	}
	if m.Image != nil {
		meta.ImageRootHash = m.Image.RootHash
	}
	return meta
}

func (s *Supervisor) finishPauseMemory(sr stopRequest, sbExit <-chan Exit) error {
	stopStart := time.Now()
	close(s.doneCh)
	s.mu.Lock()
	s.stopping = true
	s.cpClosed = true
	s.mu.Unlock()
	s.cpWG.Wait()

	_ = s.link.Close()
	s.waitActiveImageSaves(2 * time.Second)
	s.closeAllPorts()
	s.closeAllConns()
	s.wg.Wait()
	s.closeEgress()

	var stopErr error
	if snapSB, ok := s.sb.(memorySnapshotSandbox); ok {
		ctx, cancel := context.WithTimeout(context.Background(), s.opt.StopGrace)
		stopErr = snapSB.ShutdownVMM(ctx)
		cancel()
		if stopErr != nil && s.log != nil {
			s.log.Warn("shutdown paused vmm failed", "err", stopErr)
		}
	} else {
		if kerr := s.sb.Kill(); kerr != nil {
			stopErr = kerr
			if s.log != nil {
				s.log.Warn("kill paused sandbox failed", "err", kerr)
			}
		}
	}
	confirmed, stopErr := s.waitPausedSandboxExit(sbExit, stopErr)
	if !confirmed {
		tailErr := s.finishUnconfirmedStopTail(sr, stopStart, stopErr)
		if sbExit != nil {
			stoppedCleanups.handoffExit(s.id, s.sb, sbExit)
		}
		return errors.Join(stopErr, tailErr)
	}
	destroyErr := s.sb.Destroy()

	auditEvent := "pause_memory"
	stopEventReason := "stop"
	if sr.kind == stopKindIdlePauseMemory {
		auditEvent = "idle_pause_memory"
		stopEventReason = "idle_stop"
	}
	tailErr := s.finishStoppedTail(sr, stopStart, auditEvent, stopEventReason, true)
	return errors.Join(stopErr, destroyErr, tailErr)
}

func (s *Supervisor) waitPausedSandboxExit(sbExit <-chan Exit, stopErr error) (bool, error) {
	if sbExit == nil {
		if stopErr == nil {
			return true, nil
		}
		if kerr := s.sb.Kill(); kerr != nil {
			stopErr = errors.Join(stopErr, fmt.Errorf("kill paused sandbox: %w", kerr))
			if s.log != nil {
				s.log.Error("paused sandbox exit unconfirmed; preserving runtime ownership", "err", stopErr)
			}
			return false, stopErr
		}
		return true, stopErr
	}
	waitLimit := s.sandboxExitWait()
	if _, ok := s.waitSandboxExitBounded(sbExit, waitLimit); ok {
		return true, stopErr
	}
	if kerr := s.sb.Kill(); kerr != nil {
		stopErr = errors.Join(stopErr, fmt.Errorf("kill paused sandbox: %w", kerr))
		if s.log != nil {
			s.log.Warn("paused sandbox kill escalation failed", "err", kerr)
		}
	}
	if _, ok := s.waitSandboxExitBounded(sbExit, waitLimit); ok {
		return true, stopErr
	}
	timeoutErr := fmt.Errorf("paused sandbox did not confirm exit within %s", 2*waitLimit)
	stopErr = errors.Join(stopErr, timeoutErr)
	if s.log != nil {
		s.log.Error("paused sandbox exit unconfirmed; preserving runtime ownership", "err", stopErr)
	}
	return false, stopErr
}
