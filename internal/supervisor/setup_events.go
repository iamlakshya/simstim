package supervisor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
)

const (
	maxSupervisorSetupLogBytes     = 256 << 10
	maxSupervisorSetupLogLines     = 1024
	maxSupervisorSetupOutputEvents = 128
	maxSupervisorLifecycleExempt   = 16
)

type setupLogWrite struct {
	sess *sandboxSession
	data []byte
}

// eventSideEffects collects filesystem and cross-process event I/O produced
// while holding s.mu so it runs strictly after s.mu.Unlock in FIFO order.
type eventSideEffects struct {
	setupWrites []setupLogWrite
	closeLogs   []*sandboxSession
	watchEvents []api.WatchEvent
}

func (fx *eventSideEffects) empty() bool {
	return fx == nil || (len(fx.setupWrites) == 0 && len(fx.closeLogs) == 0 && len(fx.watchEvents) == 0)
}

func (fx *eventSideEffects) recordWatch(ev api.WatchEvent) {
	if fx != nil {
		fx.watchEvents = append(fx.watchEvents, ev)
	}
}

func (fx *eventSideEffects) closeSetupLog(sess *sandboxSession) {
	if fx != nil && sess != nil {
		fx.closeLogs = append(fx.closeLogs, sess)
	}
}

// enqueueEventSideEffectsLocked appends fx to s.fxQueue while s.mu is still
// held so concurrent callers always drain setup-log and watch side effects in
// exact mutex-acquisition FIFO order.
func (s *Supervisor) enqueueEventSideEffectsLocked(fx *eventSideEffects) {
	if fx == nil || fx.empty() {
		return
	}
	s.fxQueue = append(s.fxQueue, *fx)
	*fx = eventSideEffects{}
}

// drainEventSideEffects runs all queued side-effect batches in strict FIFO
// order under s.fxMu (outside s.mu).
func (s *Supervisor) drainEventSideEffects() {
	s.fxMu.Lock()
	defer s.fxMu.Unlock()
	for {
		s.mu.Lock()
		if len(s.fxQueue) == 0 {
			s.mu.Unlock()
			return
		}
		batch := s.fxQueue
		s.fxQueue = nil
		s.mu.Unlock()
		for i := range batch {
			s.execEventSideEffects(&batch[i])
		}
	}
}

func (s *Supervisor) runEventSideEffects(fx *eventSideEffects) {
	if fx != nil && !fx.empty() {
		s.mu.Lock()
		s.enqueueEventSideEffectsLocked(fx)
		s.mu.Unlock()
	}
	s.drainEventSideEffects()
}

func (s *Supervisor) execEventSideEffects(fx *eventSideEffects) {
	if fx == nil {
		return
	}
	for _, sw := range fx.setupWrites {
		s.writeSetupLog(sw.sess, sw.data)
	}
	for _, sess := range fx.closeLogs {
		sess.closeSetupLog()
	}
	for _, we := range fx.watchEvents {
		host.RecordWatchEvent(we)
	}
}

func (s *Supervisor) writeSetupLog(sess *sandboxSession, data []byte) {
	if sess == nil || len(data) == 0 {
		return
	}
	writeFailed := false
	sess.setupLogMu.Lock()
	if !sess.setupLogClosed {
		if err := s.ensureSetupLogOpenLocked(sess); err != nil {
			writeFailed = true
		} else {
			n, err := sess.setupLog.Write(data)
			if err == nil && n < len(data) {
				err = io.ErrShortWrite
			}
			if err != nil {
				if s.log != nil {
					s.log.Warn("setup log write failed; log incomplete", "session", sess.id, "err", err)
				}
				_ = sess.setupLog.Close()
				sess.setupLog = nil
				sess.setupLogClosed = true
				writeFailed = true
			}
		}
	}
	sess.setupLogMu.Unlock()
	if writeFailed {
		s.mu.Lock()
		sess.setupLogTruncated = true
		s.mu.Unlock()
	}
}

func (s *Supervisor) ensureSetupLogOpenLocked(sess *sandboxSession) error {
	if sess.setupLog != nil {
		return nil
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(sess.id)); err != nil {
		if s.log != nil {
			s.log.Warn("setup log dir failed; log incomplete", "session", sess.id, "err", err)
		}
		return err
	}
	lf, err := host.OpenRotatingLog(paths.SetupLog(sess.id))
	if err != nil {
		if s.log != nil {
			s.log.Warn("setup log open failed; log incomplete", "session", sess.id, "err", err)
		}
		return err
	}
	sess.setupLog = lf
	return nil
}

// allowCtlEventFrame applies s.limiter to ordinary guest events while giving
// pending setup_output batches their own bounded budget and ensuring one-shot
// lifecycle events (setup, setup_skipped, ended) are never starved by a
// preceding setup_output burst.
func (s *Supervisor) allowCtlEventFrame(payload []byte, now time.Time) bool {
	var hdr struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(payload, &hdr) == nil {
		switch hdr.Type {
		case "setup_output":
			s.mu.Lock()
			ok := s.hasPendingSetupLocked() && s.setupOutputEvents < maxSupervisorSetupOutputEvents
			if ok {
				s.setupOutputEvents++
			}
			s.mu.Unlock()
			if ok {
				return true
			}
		case "setup", "setup_skipped":
			s.mu.Lock()
			ok := s.hasPendingSetupLocked() && s.lifecycleExemptCount < maxSupervisorLifecycleExempt
			if ok {
				s.lifecycleExemptCount++
			}
			s.mu.Unlock()
			if ok {
				return true
			}
		case "ended":
			s.mu.Lock()
			ok := s.lifecycleExemptCount < maxSupervisorLifecycleExempt
			if ok {
				s.lifecycleExemptCount++
			}
			s.mu.Unlock()
			if ok {
				return true
			}
		}
	}
	return s.limiter.Allow(now)
}

func (s *Supervisor) hasPendingSetupLocked() bool {
	if s.ended {
		return false
	}
	for _, sess := range s.sessions {
		if sess != nil && !sess.ended && sess.setupPending {
			return true
		}
	}
	return false
}

// applyGuestSetupOutput prepares redacted setup script output lines to append
// to the session's host-side setup.log while a supervisor-approved setup or
// resume script is pending. File I/O runs after s.mu is released via fx.
// Caller holds s.mu.
func (s *Supervisor) applyGuestSetupOutput(sess *sandboxSession, ev guest.Event, nowUTC time.Time, fx *eventSideEffects) {
	if s.ended || sess.ended || !sess.setupPending || sess.setupLogTruncated || len(ev.Lines) == 0 {
		return
	}
	ts := nowUTC.Format(time.RFC3339Nano)
	var buf bytes.Buffer
	for _, raw := range ev.Lines {
		line := api.CleanText(raw, maxDetailRunes)
		if strings.TrimSpace(line) == "" {
			continue
		}
		line = s.redactSetupLineLocked(line)
		entry := ts + " " + line + "\n"
		if sess.setupLogLines >= maxSupervisorSetupLogLines || sess.setupLogBytes+int64(len(entry)) > maxSupervisorSetupLogBytes {
			sess.setupLogTruncated = true
			buf.WriteString(ts + " [setup output truncated]\n")
			break
		}
		buf.WriteString(entry)
		sess.setupLogBytes += int64(len(entry))
		sess.setupLogLines++
	}
	if buf.Len() > 0 && fx != nil {
		fx.setupWrites = append(fx.setupWrites, setupLogWrite{sess: sess, data: buf.Bytes()})
	}
}

// applyGuestSetup records setup_done or setup_failed from the guest holder's
// setup-status pipe when the supervisor requested a setup or resume script.
// At most one setup outcome is accepted per session start so a compromised
// guest cannot forge repeated setup events. Caller holds s.mu.
func (s *Supervisor) applyGuestSetup(sess *sandboxSession, ev guest.Event, fx *eventSideEffects) {
	if s.ended || sess.ended || !sess.setupPending {
		return
	}
	sess.setupPending = false
	if fx != nil {
		fx.closeLogs = append(fx.closeLogs, sess)
	}
	code := ev.ExitCode
	detail := api.CleanText(ev.Detail, 200)
	kind := api.CleanText(ev.Reason, 32)
	if kind != "setup" && kind != "resume" {
		kind = "setup"
	}
	watchKind := api.EventSetupDone
	alertKind := alerts.SetupDone
	reason := kind
	if code != 0 {
		watchKind = api.EventSetupFailed
		alertKind = alerts.SetupFailed
		reason = fmt.Sprintf("%s exited with %d", kind, code)
	}
	if s.log != nil {
		if code == 0 {
			s.log.Info("setup finished", "session", sess.id, "kind", kind, "script", detail)
		} else {
			s.log.Warn("setup failed", "session", sess.id, "kind", kind, "script", detail, "exit_code", code)
		}
	}
	s.audit.Record(AuditEntry{
		Event:    watchKind,
		Session:  sess.id,
		ExitCode: &code,
		Detail:   detail,
	})
	if fx != nil {
		fx.watchEvents = append(fx.watchEvents, api.WatchEvent{
			Event:    watchKind,
			Session:  sess.id,
			Name:     sess.m.Name,
			Agent:    sess.m.Agent.Kind,
			Detail:   detail,
			Reason:   reason,
			ExitCode: &code,
		})
	}
	if s.alerts != nil {
		ae := s.makeSessionAlert(sess.m, alertKind)
		ae.Detail = detail
		ae.DetailFrom = "guest"
		ae.Reason = reason
		ae.ExitCode = &code
		s.alerts.Notify(ae)
	}
}

// applyGuestSetupSkipped records when guest init skipped a setup or resume
// script whose SHA-256 no longer matched the approved digest. Caller holds s.mu.
func (s *Supervisor) applyGuestSetupSkipped(sess *sandboxSession, ev guest.Event, fx *eventSideEffects) {
	if s.ended || sess.ended || !sess.setupPending {
		return
	}
	sess.setupPending = false
	if fx != nil {
		fx.closeLogs = append(fx.closeLogs, sess)
	}
	reason := api.CleanText(ev.Reason, 240)
	detail := api.CleanText(ev.Detail, 200)
	if s.log != nil {
		s.log.Warn("skipped walled setup script", "session", sess.id, "script", detail, "reason", reason)
	}
	s.audit.Record(AuditEntry{
		Event:   "setup_skipped",
		Session: sess.id,
		Detail:  reason,
	})
}

func (s *Supervisor) closeAllSetupLogs() {
	s.mu.Lock()
	sessions := make([]*sandboxSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()
	for _, sess := range sessions {
		sess.closeSetupLog()
	}
}
