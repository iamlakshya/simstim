package supervisor

import (
	"context"
	"encoding/json"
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
	diskFn := s.opt.DiskUsageFunc
	if diskFn == nil {
		diskFn = host.DiskUsage
	}
	avail, total, known := diskFn(sessDir)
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
	go s.requestStopKind(stopKindStop, "stopped by request", false)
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
	go s.requestStopKind(stopKindPauseMemory, "stopped with memory kept", false)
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
		go s.requestStopKind(stopKindMaxRun, "max_run", true)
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

	prepCtx, prepCancel := context.WithTimeout(context.Background(), pausePrepareTimeout)
	resp, err := s.ctlCall(prepCtx, "prepare_pause", guest.PauseReq{FreezeMaxMS: 60000})
	prepCancel()
	if err != nil || !resp.OK {
		s.clearPausingState()
		msg := "guest init refused pause"
		if err != nil {
			msg = "guest init did not prepare pause: " + err.Error()
		} else if resp.Error != nil && resp.Error.Message != "" {
			msg = resp.Error.Message
		}
		return &proto.Error{Code: "keep_memory_failed", Message: msg, Hint: "Run stop without --keep-memory if the session cannot pause."}
	}

	rollbackGuest := func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = s.ctlCall(cctx, "cancel_pause", map[string]any{})
		ccancel()
		s.clearPausingState()
	}

	if err := paths.EnsurePrivateDir(sessDir); err != nil {
		rollbackGuest()
		return &proto.Error{Code: "keep_memory_failed", Message: err.Error(), Hint: "Check session folder permissions on the host."}
	}
	tmpDir, err := os.MkdirTemp(sessDir, ".memory-tmp-*")
	if err != nil {
		rollbackGuest()
		return &proto.Error{Code: "keep_memory_failed", Message: err.Error(), Hint: "Check disk space and permissions on the host."}
	}

	snapCtx, snapCancel := context.WithTimeout(context.Background(), pauseSnapshotTimeout)
	snapErr := snapSB.PauseAndSnapshot(snapCtx, tmpDir)
	snapCancel()
	if snapErr != nil {
		_ = os.RemoveAll(tmpDir)
		rctx, rcancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = snapSB.ResumeVM(rctx)
		rcancel()
		rollbackGuest()
		return &proto.Error{Code: "keep_memory_failed", Message: snapErr.Error(), Hint: "Run stop without --keep-memory, or check the supervisor log."}
	}

	meta := s.buildMemorySnapshotMeta(&snapM)
	if err := host.InstallMemorySnapshot(s.id, tmpDir, meta); err != nil {
		_ = os.RemoveAll(tmpDir)
		rctx, rcancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = snapSB.ResumeVM(rctx)
		rcancel()
		rollbackGuest()
		return &proto.Error{Code: "keep_memory_failed", Message: err.Error(), Hint: "Check disk space and permissions on the host."}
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
	meta := host.MemorySnapshotMeta{
		Version:      host.MemorySnapshotSchemaVersion,
		CPUs:         m.Limits.CPUs,
		MemoryBytes:  m.Limits.MemoryMax,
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

func (s *Supervisor) finishPauseMemory(sr stopRequest, sbExit <-chan Exit) {
	stopStart := time.Now()
	close(s.doneCh)
	s.mu.Lock()
	s.stopping = true
	s.cpClosed = true
	s.mu.Unlock()
	s.cpWG.Wait()

	s.closeAllPorts()
	s.closeAllConns()
	_ = s.link.Close()
	s.wg.Wait()
	s.closeEgress()

	if snapSB, ok := s.sb.(memorySnapshotSandbox); ok {
		ctx, cancel := context.WithTimeout(context.Background(), s.opt.StopGrace)
		_ = snapSB.ShutdownVMM(ctx)
		cancel()
	} else {
		_ = s.sb.Kill()
	}
	if sbExit != nil {
		<-sbExit
	}
	_ = s.sb.Destroy()

	now := time.Now().UTC()
	s.mu.Lock()
	_ = s.mem.Reap(s.id)
	s.m.GrantedPorts = nil
	s.ended = true
	applyStopToManifest(s.m, sr, now)
	if s.m.Wall != nil {
		s.m.Wall.MemoryKept = true
	}
	childCopies := s.finalizeChildrenLocked(sr, now)
	for _, cc := range childCopies {
		if cc.Wall != nil {
			cc.Wall.MemoryKept = true
		}
	}
	s.mu.Unlock()
	_ = s.save(true)
	for _, cc := range childCopies {
		_ = cc.Save()
	}

	auditEvent := "pause_memory"
	stopEventReason := "stop"
	if sr.kind == stopKindIdlePauseMemory {
		auditEvent = "idle_pause_memory"
		stopEventReason = "idle_stop"
	}
	s.emitSandboxStopped(stopEventReason)
	s.closeAlerts()
	s.audit.Record(AuditEntry{Event: auditEvent, Session: s.id, Detail: sr.reason})
	s.log.Info("sandbox paused with memory", "kind", auditEvent, "stop_ms", time.Since(stopStart).Milliseconds())
	s.closeChildSockets()
	s.closeSocket()
	<-s.acceptDone
}
