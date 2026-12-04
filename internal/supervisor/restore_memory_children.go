package supervisor

import (
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/version"
)

func findPrimaryResumedHolder(holders []guest.ResumedHolder, primaryID string) (guest.ResumedHolder, bool) {
	for _, h := range holders {
		if h.Session == primaryID {
			return h, true
		}
	}
	return guest.ResumedHolder{}, false
}

// resumedHolderStatus validates and cleans a guest holder's cached status
// reported by ctl "resume" so idle or needs_input sessions remain accurately
// reported after a memory restore without trusting arbitrary guest strings.
func resumedHolderStatus(h guest.ResumedHolder, nowUTC time.Time) (host.Status, *host.GuestClaims) {
	switch h.State {
	case api.StateWorking, api.StateIdle, api.StateNeedsInput, api.StateErrored:
		src := h.Source
		if src == "" || !sourcePattern.MatchString(src) {
			src = "guest"
		}
		reason := api.CleanText(h.Reason, maxReasonRunes)
		st := host.Status{
			State:      h.State,
			Since:      nowUTC,
			Source:     src,
			Reason:     reason,
			FullScreen: h.FullScreen,
			Claimed:    true,
		}
		gc := &host.GuestClaims{
			State:      h.State,
			Source:     src,
			Reason:     reason,
			FullScreen: h.FullScreen,
			Since:      nowUTC,
			UpdatedAt:  nowUTC,
		}
		return st, gc
	default:
		return host.Status{State: host.StateWorking, Since: nowUTC, Source: "memory_restore"}, nil
	}
}

func (s *Supervisor) finishMemoryResume(primary guest.ResumedHolder, all []guest.ResumedHolder) {
	now := time.Now()
	nowUTC := now.UTC()

	s.mu.Lock()
	unitName := s.m.Run.Unit
	s.mu.Unlock()
	if u := host.OwnUnit(s.id); u != "" {
		unitName = u
	}

	// Prepare resumed child sessions before clearing s.starting so early ctl
	// events for those children are applied in order rather than dropped as
	// foreign.
	prepared := s.prepareResumedChildren(all, unitName, nowUTC)

	var fx eventSideEffects
	var registered []*sandboxSession
	var duplicates []*sandboxSession
	s.mu.Lock()
	if s.ended || s.stopping {
		s.mu.Unlock()
		closePreparedChildren(prepared, true)
		return
	}
	s.applyStartedRuntimeLocked(primary.AgentPID, primary.Cols, primary.Rows, nowUTC)
	if s.m.Wall != nil {
		s.m.Wall.MemoryKept = false
	}
	if s.m.Labels == nil {
		s.m.Labels = map[string]string{}
	}
	s.m.Labels[host.MemoryRestoredLabel] = nowUTC.Format(time.RFC3339Nano)
	delete(s.m.Labels, host.MemoryFallbackLabel)
	st, gc := resumedHolderStatus(primary, nowUTC)
	st.OOM = s.m.Status.OOM
	s.m.Status = st
	if gc != nil {
		s.m.Guest = gc
	}
	for _, child := range prepared {
		if _, exists := s.sessions[child.id]; exists {
			duplicates = append(duplicates, child)
			continue
		}
		s.sessions[child.id] = child
		registered = append(registered, child)
	}
	s.resumedChildren = append(s.resumedChildren, registered...)
	s.lastHB = now
	s.starting = false
	s.guestCtlPorts = true
	wallLvl, wallDrv := "", ""
	if s.m.Wall != nil {
		wallLvl, wallDrv = s.m.Wall.Level, s.m.Wall.Driver
	}
	s.audit.Record(AuditEntry{Event: "resume_memory", Session: s.id, Wall: wallLvl, Driver: wallDrv, Detail: "restored from memory snapshot"})
	queued := s.earlyEvents
	s.earlyEvents = nil
	for _, ev := range queued {
		s.applyGuestEventLocked(ev, now, nowUTC, &fx)
	}
	s.enqueueEventSideEffectsLocked(&fx)
	s.mu.Unlock()
	closePreparedChildren(duplicates, false)
	s.drainEventSideEffects()

	for _, child := range registered {
		if err := s.saveChild(child.id); err != nil && s.log != nil {
			s.log.Warn("resumed child manifest not saved", "session", child.id, "err", err)
		}
	}
}

func (s *Supervisor) startResumedChildLoops() {
	s.mu.Lock()
	children := s.resumedChildren
	s.resumedChildren = nil
	s.mu.Unlock()
	for _, child := range children {
		s.startChildAcceptLoop(child)
	}
}

func (s *Supervisor) prepareResumedChildren(all []guest.ResumedHolder, unitName string, nowUTC time.Time) []*sandboxSession {
	var out []*sandboxSession
	seen := make(map[string]struct{}, len(all))
	for _, h := range all {
		if h.Session == "" || h.Session == s.id || !h.Alive {
			continue
		}
		if !api.ValidSessionID(h.Session) {
			if s.log != nil {
				s.log.Warn("ignoring invalid resumed child session id", "session", api.CleanText(h.Session, 64))
			}
			continue
		}
		if _, dup := seen[h.Session]; dup {
			if s.log != nil {
				s.log.Warn("ignoring duplicate resumed child session id", "session", h.Session)
			}
			continue
		}
		if len(out) >= maxSandboxChildren {
			if s.log != nil {
				s.log.Warn("resumed child session limit reached", "limit", maxSandboxChildren)
			}
			break
		}
		seen[h.Session] = struct{}{}
		if child := s.prepareResumedChild(h, unitName, nowUTC); child != nil {
			out = append(out, child)
		}
	}
	return out
}

func closePreparedChildren(children []*sandboxSession, unlink bool) {
	for _, child := range children {
		if child.ln != nil {
			if unlink {
				_ = child.ln.Close()
			} else {
				closeListenerKeepFile(child.ln)
			}
		}
		if unlink {
			_ = os.Remove(paths.Socket(child.id))
		}
	}
}

func (s *Supervisor) prepareResumedChild(h guest.ResumedHolder, unitName string, nowUTC time.Time) *sandboxSession {
	cm, err := host.LoadManifest(h.Session)
	if err != nil || cm.ID != h.Session || cm.SandboxOf != s.id {
		return nil
	}
	s.mu.Lock()
	blocked := s.ended || s.stopping || s.sessions[h.Session] != nil
	s.mu.Unlock()
	if blocked {
		return nil
	}
	sock := paths.Socket(cm.ID)
	for _, dir := range []string{filepath.Dir(filepath.Dir(sock)), filepath.Dir(sock)} {
		if err := paths.EnsurePrivateDir(dir); err != nil {
			if s.log != nil {
				s.log.Warn("reopen resumed child socket dir failed", "session", cm.ID, "err", err)
			}
			return nil
		}
	}
	ln, err := host.ListenPrivate(sock, "the resumed child session's socket")
	if err != nil {
		if s.log != nil {
			s.log.Warn("reopen resumed child socket failed", "session", cm.ID, "err", err)
		}
		return nil
	}
	cm.SSHConnections = 0
	cm.Run = host.Runtime{
		HolderPID: os.Getpid(),
		AgentPID:  h.AgentPID,
		Unit:      unitName,
		Socket:    sock,
		BootID:    host.BootID(),
		StartedAt: nowUTC,
	}
	if exe, eerr := os.Executable(); eerr == nil {
		cm.HolderBinary = exe
	}
	cm.HostVersion = version.Version
	if h.Cols > 0 && h.Rows > 0 {
		cm.Term.Cols, cm.Term.Rows = h.Cols, h.Rows
	}
	if cm.Wall != nil {
		cm.Wall.MemoryKept = false
	}
	st, gc := resumedHolderStatus(h, nowUTC)
	st.OOM = cm.Status.OOM
	cm.Status = st
	if gc != nil {
		cm.Guest = gc
	}
	return &sandboxSession{
		id: cm.ID,
		m:  cm,
		ln: ln,
	}
}
