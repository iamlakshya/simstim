package supervisor

import (
	"context"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
)

type stopKind int

const (
	stopKindKill stopKind = iota
	stopKindStop
	stopKindHostStop
	stopKindDiskFull
	stopKindIdleStop
	stopKindMaxRun
	stopKindRemoveOnExit
	stopKindPauseMemory
	stopKindIdlePauseMemory
)

type stopRequest struct {
	kind   stopKind
	reason string
	system bool
}

func (s *Supervisor) requestStop(reason string, system bool) {
	s.requestStopKind(stopKindKill, reason, system)
}

func (s *Supervisor) requestStopKind(kind stopKind, reason string, system bool) {
	s.stopOnce.Do(func() {
		s.stopCh <- stopRequest{kind: kind, reason: reason, system: system}
	})
}

func (s *Supervisor) finishHostSignal(sigVal os.Signal, sbExit <-chan Exit) {
	s.log.Info("stopping on signal", "signal", sigVal.String())
	s.finishStopReq(stopRequest{kind: stopKindHostStop, reason: "stopped with the host", system: true}, sbExit)
}

// waitEnd waits for the first shutdown trigger, draining any host-shutdown
// signal queued during startup before racing it against sbExit or link.Done.
func (s *Supervisor) waitEnd(sig <-chan os.Signal, sbExit <-chan Exit) {
	select {
	case sigVal := <-sig:
		s.finishHostSignal(sigVal, sbExit)
		return
	default:
	}

	select {
	case sr := <-s.stopCh:
		s.finishStopReq(sr, sbExit)
	case sigVal := <-sig:
		s.finishHostSignal(sigVal, sbExit)
	case ex := <-sbExit:
		s.finishSandboxExit(ex)
	case <-s.link.Done():
		s.finishLinkClosed(sbExit)
	}
}

// finishStopReq shuts down the sandbox cleanly (guest ctl stop, then driver
// Stop such as Cloud Hypervisor ACPI power-button, then Kill fallback), closes
// the egress process and sockets, removes temporary VMM/runtime files via
// Destroy (keeping disk.img and state), and updates the trusted manifest.
// Stop keeps no screen and makes no memory snapshot (questions 10 and 11).
func (s *Supervisor) finishStopReq(sr stopRequest, sbExit <-chan Exit) {
	if sr.kind == stopKindPauseMemory || sr.kind == stopKindIdlePauseMemory {
		s.finishPauseMemory(sr, sbExit)
		return
	}
	stopStart := time.Now()
	close(s.doneCh)
	s.mu.Lock()
	s.stopping = true
	s.cpClosed = true
	s.mu.Unlock()
	s.cpWG.Wait()

	deadline := time.Now().Add(s.opt.StopGrace)
	ctlCtx, ctlCancel := context.WithDeadline(context.Background(), deadline)
	_, ctlErr := s.ctlCall(ctlCtx, "stop", guest.StopReq{GraceMS: int(s.opt.StopGrace / time.Millisecond)})
	ctlCancel()

	drainSBExit := func() {
		if sbExit != nil {
			<-sbExit
		}
	}

	// If ctl "stop" was acknowledged, wall-init is already running its own
	// shutdown with StopGrace plus keep-file persistence; give it that window
	// plus a short buffer before escalating with Stop.
	if ctlErr == nil {
		rem := time.Until(deadline) + 2*time.Second
		if sbExit != nil && rem > 0 {
			t := time.NewTimer(rem)
			select {
			case <-sbExit:
				t.Stop()
			case <-t.C:
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = s.sb.Stop(ctx, 2*time.Second)
				cancel()
				<-sbExit
			}
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = s.sb.Stop(ctx, 2*time.Second)
			cancel()
			drainSBExit()
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), s.opt.StopGrace)
		_ = s.sb.Stop(ctx, s.opt.StopGrace)
		cancel()
		drainSBExit()
	}

	s.closeAllPorts()
	s.closeAllConns()
	_ = s.link.Close()
	s.wg.Wait()
	s.closeEgress()
	_ = s.sb.Destroy()

	if sr.kind == stopKindRemoveOnExit {
		removed, stopReason := host.FinishDetachedWalledOnExitWith(s.id, s.closeAlerts)
		if removed {
			s.closeChildSockets()
			s.closeSocket()
			<-s.acceptDone
			s.clearSecretRules()
			return
		}
		if stopReason != "" {
			now := time.Now().UTC()
			s.mu.Lock()
			_ = s.mem.Reap(s.id)
			s.m.GrantedPorts = nil
			s.m.SSHConnections = 0
			s.m.Run.HolderPID, s.m.Run.AgentPID, s.m.Run.Unit = 0, 0, ""
			s.m.Guest = nil
			s.ended = true
			s.m.Status = host.Status{State: host.StateStopped, Since: now, Source: "supervisor", Reason: stopReason, Claimed: false}
			childCopies := s.finalizeChildrenLocked(stopRequest{kind: stopKindStop, reason: stopReason, system: true}, now)
			s.mu.Unlock()
			_ = s.save(true)
			for _, cc := range childCopies {
				_ = cc.Save()
			}
			s.emitSandboxStopped("unpulled_commits")
			s.closeAlerts()
			s.closeChildSockets()
			s.closeSocket()
			<-s.acceptDone
			s.clearSecretRules()
			return
		}
	}

	var auditEvent string
	stopEventReason := ""
	switch sr.kind {
	case stopKindKill, stopKindRemoveOnExit:
		auditEvent = "kill"
	case stopKindStop:
		auditEvent = "stop"
		stopEventReason = "stop"
	case stopKindHostStop:
		auditEvent = "host_stop"
	case stopKindIdleStop:
		auditEvent = "idle_stop"
		stopEventReason = "idle_stop"
	case stopKindMaxRun:
		auditEvent = "max_run"
		stopEventReason = "max_run"
	case stopKindDiskFull:
		auditEvent = "disk_full_stop"
	default:
		// Pause-memory kinds return early via finishPauseMemory above.
		auditEvent = "kill"
	}
	s.finishStoppedTail(sr, stopStart, auditEvent, stopEventReason, false)
}

func (s *Supervisor) finishStoppedTail(sr stopRequest, stopStart time.Time, auditEvent, stopEventReason string, memoryKept bool) {
	now := time.Now().UTC()
	s.mu.Lock()
	_ = s.mem.Reap(s.id)
	s.m.GrantedPorts = nil
	s.m.SSHConnections = 0
	s.ended = true
	applyStopToManifest(s.m, sr, now)
	if memoryKept && s.m.Wall != nil {
		s.m.Wall.MemoryKept = true
	}
	childCopies := s.finalizeChildrenLocked(sr, now)
	if memoryKept {
		for _, cc := range childCopies {
			if cc.Wall != nil {
				cc.Wall.MemoryKept = true
			}
		}
	}
	s.mu.Unlock()
	_ = s.save(true)
	for _, cc := range childCopies {
		_ = cc.Save()
	}

	if stopEventReason != "" {
		s.emitSandboxStopped(stopEventReason)
	}
	s.closeAlerts()
	s.audit.Record(AuditEntry{Event: auditEvent, Session: s.id, Detail: sr.reason})
	if memoryKept {
		s.log.Info("sandbox paused with memory", "kind", auditEvent, "stop_ms", time.Since(stopStart).Milliseconds())
	} else {
		s.log.Info("sandbox stopped", "kind", auditEvent, "stop_ms", time.Since(stopStart).Milliseconds())
	}
	// Close the session sockets last so callers polling alive(id) (such as
	// resume, stop or delete) wait until sb.Destroy and the final manifest saves finish.
	s.closeChildSockets()
	s.closeSocket()
	<-s.acceptDone
	s.clearSecretRules()
}

func (s *Supervisor) finishSandboxExit(ex Exit) {
	close(s.doneCh)
	_ = s.link.Close()
	s.waitActiveImageSaves(2 * time.Second)
	s.mu.Lock()
	s.cpClosed = true
	s.mu.Unlock()
	s.closeAllPorts()
	s.closeAllConns()
	s.cpWG.Wait()
	s.wg.Wait()
	s.closeEgress()
	_ = s.sb.Destroy()

	var sandboxErrReason string
	var sandboxErrCode *int
	var sandboxErrSig string
	s.mu.Lock()
	s.m.GrantedPorts = nil
	s.m.SSHConnections = 0
	if !s.ended && !s.stopping {
		s.ended = true
		newKills := s.mem.Reap(s.id)
		oom := newKills && ex.Signal == syscall.SIGKILL.String()
		code := ex.Code
		if code == 0 && ex.Err != nil {
			code = 1
		}
		st := host.Status{
			State:    host.StateErrored,
			Since:    time.Now().UTC(),
			ExitCode: &code,
			Signal:   ex.Signal,
			OOM:      oom,
			Source:   "sandbox",
			Reason:   "the sandbox exited unexpectedly",
			Claimed:  false,
		}
		if oom {
			st.Reason = "oom"
		}
		s.m.Status = st
		if !s.alertedEnd {
			s.alertedEnd = true
			s.alertEnded(code, ex.Signal, oom)
		}
		sandboxErrReason = st.Reason
		sandboxErrCode = &code
		sandboxErrSig = ex.Signal
		s.audit.Record(AuditEntry{Event: "link_error", Session: s.id, ExitCode: &code, Signal: ex.Signal, OOM: oom})
	}
	childCopies := s.finalizeChildrenLocked(stopRequest{kind: stopKindKill, reason: "the sandbox exited unexpectedly"}, time.Now().UTC())
	s.mu.Unlock()
	if sandboxErrReason != "" {
		s.emitSandboxError(sandboxErrReason, sandboxErrCode, sandboxErrSig)
	}
	s.closeAlerts()
	_ = s.save(true)
	for _, cc := range childCopies {
		_ = cc.Save()
	}
	s.closeChildSockets()
	s.closeSocket()
	<-s.acceptDone
	s.clearSecretRules()
}

func (s *Supervisor) finishLinkClosed(sbExit <-chan Exit) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = s.sb.Stop(ctx, 2*time.Second)
	cancel()
	var ex Exit
	if sbExit != nil {
		ex = <-sbExit
	} else {
		ex = s.sb.Wait()
	}
	s.finishSandboxExit(ex)
}

// applyStopToManifest updates a primary or child session manifest according to
// sr so child sessions mirror the primary session's state and cleared runtime/
// guest fields across host_stop, stop/idle_stop/disk_full, and kill.
func applyStopToManifest(m *host.Manifest, sr stopRequest, now time.Time) {
	m.DebugUntil = nil
	m.SSHConnections = 0
	switch sr.kind {
	case stopKindHostStop:
		// Host shutdown (SIGTERM/SIGINT/SIGHUP): preserve Status.State so
		// host.Restore(false) after reboot restores active sessions and lazily
		// transitions idle microvms to StateStopped (spec 6.6).
		m.Run.HolderPID = 0
		m.Run.AgentPID = 0
		m.Run.Unit = ""
		m.Guest = nil
		m.Status.Reason = sr.reason
		m.Status.Source = "system"
		m.Status.Claimed = false
	case stopKindStop, stopKindDiskFull, stopKindIdleStop, stopKindMaxRun, stopKindPauseMemory, stopKindIdlePauseMemory:
		src := "user"
		if sr.system {
			src = "system"
		}
		m.Run.HolderPID = 0
		m.Run.AgentPID = 0
		m.Run.Unit = ""
		m.Run.RespawnCount = 0
		m.Guest = nil
		if m.Wall != nil && sr.kind != stopKindPauseMemory && sr.kind != stopKindIdlePauseMemory {
			m.Wall.MemoryKept = false
		}
		m.Status = host.Status{
			State:   host.StateStopped,
			Since:   now,
			Source:  src,
			Reason:  sr.reason,
			Claimed: false,
		}
	default:
		switch {
		case sr.system:
			m.Status.Reason, m.Status.Source, m.Status.Claimed = sr.reason, "system", false
		case !api.StatusEnded(m.Status.State, m.Status.Source):
			m.Status = host.Status{State: host.StateExited, Since: now, Reason: sr.reason, Claimed: false}
		default:
			m.Status.Claimed = false
		}
	}
}

// checkIdleStop enforces [sandbox] idle_stop for this session using
// host.SessionIdleDecide (isolation spec 6.6, question 9). Off by default
// until configured.
func (s *Supervisor) checkIdleStop(now time.Time) {
	after := s.opt.IdleStop
	s.mu.Lock()
	if s.ended || s.stopping || s.pausing {
		s.mu.Unlock()
		return
	}
	if after <= 0 && s.m.Wall != nil && s.m.Wall.IdleStop != "" {
		if d, err := host.ParseIdleStop(s.m.Wall.IdleStop); err == nil {
			after = d
		}
	}
	if after <= 0 {
		s.mu.Unlock()
		return
	}
	state := s.m.Status.State
	working := state == host.StateWorking || state == host.StateStarting
	if !working {
		for _, sess := range s.sessions {
			if sess != nil && sess.m != nil && !sess.ended {
				st := sess.m.Status.State
				if st == host.StateWorking || st == host.StateStarting {
					working = true
					break
				}
			}
		}
	}
	busy := s.attached.Load() > 0 || s.sshOpen.Load() > 0 || working
	nextBusyAt, shouldStop := host.SessionIdleDecide(now, s.idleBusyAt, busy, after)
	s.idleBusyAt = nextBusyAt
	keepMem := shouldStop && s.shouldIdleKeepMemoryLocked()
	startIdlePause := false
	if shouldStop && keepMem && !s.cpClosed && s.idlePauseBusy.CompareAndSwap(false, true) {
		s.cpWG.Add(1)
		startIdlePause = true
	}
	s.mu.Unlock()

	if shouldStop {
		if keepMem {
			if startIdlePause {
				s.log.Info("pausing sandbox with memory: idle_stop", "after", after.String())
				go s.runIdlePauseMemory(after)
			}
			return
		}
		reason := "idle for " + after.String()
		s.log.Info("stopping sandbox: idle_stop", "after", after.String())
		s.requestStopKind(stopKindIdleStop, reason, true)
	}
}

func (s *Supervisor) acceptLoop() {
	defer close(s.acceptDone)
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		if !s.trackConn(conn) {
			continue
		}
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.untrackConn(c)
			s.serveConn(c)
		}(conn)
	}
}

func (s *Supervisor) trackConn(c net.Conn) bool {
	s.connMu.Lock()
	if s.conns == nil || len(s.conns) >= s.maxConns() {
		s.connMu.Unlock()
		_ = c.Close()
		return false
	}
	s.conns[c] = struct{}{}
	// Add to wg under connMu so every Add strictly happens-before
	// closeAllConns() (which sets conns=nil under connMu) and s.wg.Wait().
	s.wg.Add(1)
	s.connMu.Unlock()
	return true
}

func (s *Supervisor) untrackConn(c net.Conn) {
	s.connMu.Lock()
	delete(s.conns, c)
	s.connMu.Unlock()
}

func (s *Supervisor) closeAllConns() {
	s.connMu.Lock()
	conns := s.conns
	s.conns = nil
	s.connMu.Unlock()
	for c := range conns {
		_ = c.Close()
	}
}
