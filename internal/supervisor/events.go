package supervisor

import (
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/proto"
)

// maxEarlyEvents caps guest ctl events queued before bootSandbox records the
// trusted start fields, preventing an untrusted guest from growing memory.
const (
	maxEarlyEvents          = 64
	maxEarlyLifecycleEvents = 16
	maxAgentIDHistory       = 64
	agentIDSaveMinInterval  = time.Second
)

func (s *Supervisor) tickLoop() {
	defer s.wg.Done()
	t := time.NewTicker(s.opt.TickInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.step()
		case <-s.doneCh:
			return
		}
	}
}

func (s *Supervisor) step() {
	var sample host.MemSample
	dir := s.mem.Dir()
	if dir != "" {
		sample = host.ReadUnitMemSample(dir)
	}
	now := time.Now()
	s.mu.Lock()
	var typedAt time.Time
	if s.alerts != nil {
		typedAt = s.alerts.TypedAt()
	}
	memRes := s.mem.Step(sample, s.m.Status.Source == host.SrcMemory, typedAt)
	if memRes.Warned {
		s.alertMemory(memRes.Usage)
	}
	var fx eventSideEffects
	if memRes.ChildOOM {
		s.m.Status.OOM = true
		if s.m.Status.State != host.StateNeedsInput {
			s.m.Status.Reason = api.ReasonChildOOM
		}
		s.dirty = true
		fx.recordWatch(api.WatchEvent{
			Event:   api.EventOOM,
			Session: s.id,
			Name:    s.m.Name,
			Agent:   s.m.Agent.Kind,
			Reason:  api.ReasonChildOOM,
			OOM:     true,
		})
		s.alertEvent(alerts.OOM)
	}
	if !s.ended {
		s.reconcileStatus(memRes)
	}
	if !s.ended && !s.stopping && !s.pausing && !s.hbSilent && now.Sub(s.lastHB) > s.opt.HeartbeatTimeout {
		s.hbSilent = true
		s.log.Warn("guest link silent", "since", now.Sub(s.lastHB))
		s.audit.Record(AuditEntry{Event: "link_silent", Session: s.id})
		s.alertEvent(alerts.LinkSilent)
	}
	if aerr, ok := s.audit.TakePendingAlert(); ok {
		reason := "audit log write failed: " + api.CleanText(aerr.Error(), 120)
		if s.alerts != nil {
			ev := s.makeAlert(alerts.HealthDegraded)
			ev.Reason = reason
			s.alerts.Notify(ev)
		}
		fx.recordWatch(api.WatchEvent{
			Event:   api.EventSandboxError,
			Session: s.id,
			Name:    s.m.Name,
			Agent:   s.m.Agent.Kind,
			Reason:  reason,
		})
	}
	dirty := s.dirty
	s.dirty = false
	ended := s.ended
	var childIDs []string
	for id, sess := range s.sessions {
		if id == s.id || !sess.dirty {
			continue
		}
		sess.dirty = false
		childIDs = append(childIDs, id)
	}
	s.enqueueEventSideEffectsLocked(&fx)
	s.mu.Unlock()
	s.drainEventSideEffects()
	if !ended && dir != "" {
		s.res.Record(s.id, dir, sample.Current, now)
	}
	if dirty {
		if err := s.saveOrMarkDirty(); err != nil && s.log != nil {
			s.log.Warn("manifest not saved", "err", err)
		}
	}
	s.checkDisk(now)
	s.checkIdleStop(now)
	for _, cid := range childIDs {
		if err := s.saveChildOrMarkDirty(cid); err != nil && s.log != nil {
			s.log.Warn("child manifest not saved", "session", cid, "err", err)
		}
	}
}

// reconcileStatus combines trusted memory warnings and network holds with
// guest claims. Caller holds s.mu.
func (s *Supervisor) reconcileStatus(memRes host.MemTickResult) {
	if len(s.held) > 0 {
		return
	}
	if memRes.Mark {
		if s.m.Status.State != host.StateNeedsInput || s.m.Status.Source != host.SrcMemory || s.m.Status.Reason != memRes.Reason {
			// Agent's own needs_input takes precedence over memory warning.
			if s.m.Guest == nil || s.m.Guest.State != host.StateNeedsInput {
				s.m.Status = host.Status{
					State:      host.StateNeedsInput,
					Since:      time.Now().UTC(),
					Source:     host.SrcMemory,
					Reason:     memRes.Reason,
					FullScreen: s.m.Status.FullScreen,
					OOM:        s.m.Status.OOM,
					Claimed:    false,
				}
				s.dirty = true
			}
		}
		return
	}
	if s.m.Status.Source == host.SrcMemory && s.m.Guest != nil && s.m.Guest.State != "" {
		s.m.Status = host.Status{
			State:      s.m.Guest.State,
			Since:      s.m.Guest.Since,
			Source:     s.m.Guest.Source,
			Reason:     s.m.Guest.Reason,
			FullScreen: s.m.Guest.FullScreen,
			OOM:        s.m.Status.OOM,
			Claimed:    !s.isWallNoneLocked(),
		}
		s.dirty = true
	}
}

func (s *Supervisor) applyGuestEvent(ev guest.Event) {
	now := time.Now()
	nowUTC := now.UTC()

	var fx eventSideEffects
	s.mu.Lock()
	if s.starting {
		enqueueEarlyEvent(&s.earlyEvents, ev)
		s.mu.Unlock()
		return
	}
	savePrimary, saveChildID, foreign := s.applyGuestEventLocked(ev, now, nowUTC, &fx)
	s.enqueueEventSideEffectsLocked(&fx)
	s.mu.Unlock()

	s.drainEventSideEffects()
	if foreign && s.log != nil {
		s.log.Warn("dropped ctl event for foreign session", "event", ev.Type, "session", ev.Session)
		return
	}
	if savePrimary {
		if err := s.saveOrMarkDirty(); err != nil && s.log != nil {
			s.log.Warn("manifest not saved after guest event", "event", ev.Type, "err", err)
		}
	}
	if saveChildID != "" {
		if err := s.saveChildOrMarkDirty(saveChildID); err != nil && s.log != nil {
			s.log.Warn("child manifest not saved after guest event", "session", saveChildID, "event", ev.Type, "err", err)
		}
	}
}

// applyGuestEventLocked applies one validated guest event. Caller holds s.mu.
func (s *Supervisor) applyGuestEventLocked(ev guest.Event, now, nowUTC time.Time, fx *eventSideEffects) (savePrimary bool, saveChildID string, foreign bool) {
	targetID := ev.Session
	if targetID == "" {
		targetID = s.id
	}
	sess := s.sessions[targetID]
	if sess == nil && targetID == s.id && s.m != nil {
		sess = &sandboxSession{id: s.id, m: s.m}
		if s.sessions == nil {
			s.sessions = map[string]*sandboxSession{}
		}
		s.sessions[s.id] = sess
	}
	if sess == nil {
		return false, "", true
	}
	if sess.starting {
		enqueueEarlyEvent(&sess.earlyEvents, ev)
		return false, "", false
	}
	isPrimary := targetID == s.id
	markDirty := func() {
		if isPrimary {
			s.dirty = true
		} else {
			sess.dirty = true
		}
	}
	var save bool
	switch ev.Type {
	case "heartbeat":
		s.lastHB = now
		s.hbSilent = false
	case "activity":
		sess.m.LastActivityAt = nowUTC
		markDirty()
	case "resize":
		if ev.Cols > 0 && ev.Rows > 0 {
			sess.m.Term.Cols, sess.m.Term.Rows = ev.Cols, ev.Rows
			markDirty()
		}
	case "agent_id":
		save = s.applyAgentID(sess, ev, now, nowUTC)
	case "status":
		s.applyGuestStatus(sess, ev, nowUTC, fx)
	case "alert":
		s.applyGuestAlert(sess, ev, fx)
	case "setup_output":
		s.applyGuestSetupOutput(sess, ev, nowUTC, fx)
	case "setup":
		s.applyGuestSetup(sess, ev, fx)
	case "setup_skipped":
		s.applyGuestSetupSkipped(sess, ev, fx)
	case "ports":
		s.applyGuestPorts(ev, nowUTC)
	case "mem":
		s.applyGuestMem(ev, nowUTC)
	case "refs":
		s.applyGuestRefs(ev, nowUTC)
	case "debug":
		if s.isWallNoneLocked() {
			save = s.applyGuestDebug(sess, ev)
		}
	case "ended":
		save = s.applyGuestEnded(sess, ev, nowUTC, fx)
	}
	if !save {
		return false, "", false
	}
	if isPrimary {
		return true, "", false
	}
	return false, targetID, false
}

// applyAgentID checks and records an agent session ID reported by the guest.
// History is capped to maxAgentIDHistory and rapid flips rely on tickLoop's
// dirty flush rather than rewriting manifest.json synchronously on every flip.
// Caller holds s.mu.
func (s *Supervisor) applyAgentID(sess *sandboxSession, ev guest.Event, now, nowUTC time.Time) bool {
	agent, _ := agents.Find(sess.m.Agent.Kind)
	if err := agent.CheckID(ev.AgentID); err != nil {
		if s.log != nil {
			s.log.Warn("session ID from guest not kept", "session", sess.id, "reason", err.Error(), "kind", sess.m.Agent.Kind)
		}
		return false
	}
	if ev.AgentID == sess.m.Agent.AgentSessionID {
		return false
	}
	sess.m.Agent.AgentSessionID = ev.AgentID
	sess.m.Agent.IDSource = "hook"
	sess.m.Agent.IDHistory = append(sess.m.Agent.IDHistory, host.IDEvent{ID: ev.AgentID, Source: ev.IDSource, At: nowUTC})
	if len(sess.m.Agent.IDHistory) > maxAgentIDHistory {
		trimmed := make([]host.IDEvent, maxAgentIDHistory)
		copy(trimmed, sess.m.Agent.IDHistory[len(sess.m.Agent.IDHistory)-maxAgentIDHistory:])
		sess.m.Agent.IDHistory = trimmed
	}
	if sess.id == s.id {
		s.dirty = true
	} else {
		sess.dirty = true
	}
	if !sess.lastAgentIDSave.IsZero() && now.Sub(sess.lastAgentIDSave) < agentIDSaveMinInterval {
		return false
	}
	sess.lastAgentIDSave = now
	return true
}

// applyGuestStatus stores a guest status claim while the sandbox is alive.
// Caller holds s.mu.
func (s *Supervisor) applyGuestStatus(sess *sandboxSession, ev guest.Event, nowUTC time.Time, fx *eventSideEffects) {
	if s.ended || s.stopping || sess.ended {
		return
	}
	prevState := sess.m.Status.State
	var prevPorts []api.Port
	var prevMem *host.GuestMemClaim
	var prevRefs map[string]string
	if sess.m.Guest != nil {
		prevPorts = sess.m.Guest.Ports
		prevMem = sess.m.Guest.Mem
		prevRefs = sess.m.Guest.Refs
	}
	sess.m.Guest = &host.GuestClaims{
		State:      ev.State,
		Source:     ev.Source,
		Reason:     ev.Reason,
		FullScreen: ev.FullScreen,
		Since:      nowUTC,
		Ports:      prevPorts,
		Mem:        prevMem,
		Refs:       prevRefs,
		UpdatedAt:  nowUTC,
	}
	if s.alerts != nil {
		s.alerts.StateChanged()
	}
	if sess.id == s.id && len(s.held) > 0 {
		s.dirty = true
		return
	}
	if sess.m.Status.Source != host.SrcMemory || ev.State == host.StateNeedsInput {
		sess.m.Status = host.Status{
			State:      ev.State,
			Since:      nowUTC,
			Source:     ev.Source,
			Reason:     ev.Reason,
			FullScreen: ev.FullScreen,
			OOM:        sess.m.Status.OOM,
			Claimed:    !s.isWallNoneLocked(),
		}
		if sess.m.Status.OOM && ev.State != host.StateNeedsInput && ev.Reason == "" {
			sess.m.Status.Reason = api.ReasonChildOOM
		}
	}
	if sess.id == s.id {
		s.dirty = true
	} else {
		sess.dirty = true
	}
	if prevState != ev.State {
		fx.recordWatch(api.WatchEvent{
			Event:   api.EventStateChanged,
			Session: sess.id,
			Name:    sess.m.Name,
			Agent:   sess.m.Agent.Kind,
			State:   ev.State,
			Prev:    prevState,
			Reason:  ev.Reason,
		})
	}
}

// applyGuestAlert forwards an allowlisted agent-side alert. Caller holds s.mu.
func (s *Supervisor) applyGuestAlert(sess *sandboxSession, ev guest.Event, fx *eventSideEffects) {
	if s.ended || sess.ended {
		return
	}
	switch ev.Kind {
	case alerts.NeedsInput:
		fx.recordWatch(api.WatchEvent{
			Event:   api.EventNeedsInput,
			Session: sess.id,
			Name:    sess.m.Name,
			Agent:   sess.m.Agent.Kind,
			Detail:  ev.Detail,
		})
		if s.alerts != nil {
			ae := s.makeSessionAlert(sess.m, alerts.NeedsInput)
			ae.Detail = ev.Detail
			if !s.isWallNoneLocked() {
				ae.DetailFrom = "guest"
			}
			s.alerts.Notify(ae)
		}
	case alerts.TurnDone:
		fx.recordWatch(api.WatchEvent{
			Event:   api.EventTurnDone,
			Session: sess.id,
			Name:    sess.m.Name,
			Agent:   sess.m.Agent.Kind,
			TurnMS:  time.Duration(ev.TurnNS).Milliseconds(),
		})
		if s.alerts != nil && ev.TurnNS > 0 {
			ae := s.makeSessionAlert(sess.m, alerts.TurnDone)
			ae.Turn = time.Duration(ev.TurnNS)
			s.alerts.Notify(ae)
		}
		s.scheduleCheckpointLocked(ev.TurnNS)
	}
}

// applyGuestEnded records an agent exit reported by the untrusted guest as a
// guest claim while the sandbox process itself is still alive. Trusted end,
// OOM reaping, and link_silent teardown happen only when the sandbox exits.
// Caller holds s.mu.
func (s *Supervisor) applyGuestEnded(sess *sandboxSession, ev guest.Event, nowUTC time.Time, fx *eventSideEffects) bool {
	if s.ended || s.stopping || sess.ended || sess.guestEnded {
		return false
	}
	sess.guestEnded = true
	sess.setupPending = false
	fx.closeSetupLog(sess)
	code := ev.ExitCode
	state := host.StateExited
	if code != 0 || ev.Signal != "" {
		state = host.StateErrored
	}
	var prevRefs map[string]string
	if sess.m.Guest != nil {
		prevRefs = sess.m.Guest.Refs
	}
	src := "guest"
	if s.isWallNoneLocked() {
		src = "process"
	}
	oom := sess.m.Status.OOM
	if s.isWallNoneLocked() {
		state, oom = s.applyNoneEndedLocked(sess, code, ev.Signal, nowUTC)
	} else {
		if sess.m.Status.Source != host.SrcMemory {
			sess.m.Status = host.Status{
				State:    state,
				Since:    nowUTC,
				ExitCode: &code,
				Signal:   ev.Signal,
				OOM:      oom,
				Source:   src,
				Claimed:  true,
			}
		}
		if sess.id == s.id {
			s.dirty = false
		} else {
			sess.dirty = false
		}
	}
	sess.m.Guest = &host.GuestClaims{
		State:     state,
		Source:    src,
		Since:     nowUTC,
		Refs:      prevRefs,
		UpdatedAt: nowUTC,
	}
	s.audit.Record(AuditEntry{Event: "guest_end", Session: sess.id, ExitCode: &code, Signal: ev.Signal})
	fx.recordWatch(api.WatchEvent{
		Event:    api.EventEnded,
		Session:  sess.id,
		Name:     sess.m.Name,
		Agent:    sess.m.Agent.Kind,
		State:    state,
		ExitCode: &code,
		Signal:   ev.Signal,
		OOM:      oom,
	})
	if sess.id == s.id && s.m.RemoveOnExit && s.attached.Load() == 0 && (!s.m.RemoveWaitAttach || s.everAttached.Load()) {
		go s.requestStopKind(stopKindRemoveOnExit, "remove_on_exit", false)
	}
	return true
}

func (s *Supervisor) noteAttach(sessionID string, a proto.Attach) {
	s.mu.Lock()
	if sess := s.sessions[sessionID]; sess != nil {
		sess.m.LastAttachedAt = time.Now().UTC()
		if sessionID == s.id {
			s.mem.NoteAttach(a.Reconnect)
			s.dirty = true
		} else {
			sess.dirty = true
		}
	}
	s.mu.Unlock()
}
