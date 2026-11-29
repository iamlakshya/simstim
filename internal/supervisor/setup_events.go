package supervisor

import (
	"encoding/json"
	"fmt"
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

// applyGuestSetupOutput appends redacted-on-read setup script output lines to
// the session's host-side setup.log while a supervisor-approved setup or resume
// script is pending. Once setup finishes or is skipped, further setup_output
// events are ignored so agent output can never enter setup.log. Caller holds s.mu.
func (s *Supervisor) applyGuestSetupOutput(sess *sandboxSession, ev guest.Event, nowUTC time.Time) {
	if s.ended || sess.ended || !sess.setupPending || sess.setupLogTruncated || len(ev.Lines) == 0 {
		return
	}
	if sess.setupLog == nil {
		if err := paths.EnsurePrivateDir(paths.SessionDir(sess.id)); err != nil {
			if s.log != nil {
				s.log.Warn("setup log dir failed", "session", sess.id, "err", err)
			}
			return
		}
		lf, err := host.OpenRotatingLog(paths.SetupLog(sess.id))
		if err != nil {
			if s.log != nil {
				s.log.Warn("setup log open failed", "session", sess.id, "err", err)
			}
			return
		}
		sess.setupLog = lf
	}
	ts := nowUTC.Format(time.RFC3339Nano)
	for _, raw := range ev.Lines {
		line := api.CleanText(raw, maxDetailRunes)
		if strings.TrimSpace(line) == "" {
			continue
		}
		line = s.redactSetupLineLocked(line)
		entry := ts + " " + line + "\n"
		if sess.setupLogLines >= maxSupervisorSetupLogLines || sess.setupLogBytes+int64(len(entry)) > maxSupervisorSetupLogBytes {
			sess.setupLogTruncated = true
			_, _ = sess.setupLog.Write([]byte(ts + " [setup output truncated]\n"))
			return
		}
		if n, err := sess.setupLog.Write([]byte(entry)); err == nil {
			sess.setupLogBytes += int64(n)
			sess.setupLogLines++
		}
	}
}

// applyGuestSetup records setup_done or setup_failed from the guest holder's
// setup-status pipe when the supervisor requested a setup or resume script.
// At most one setup outcome is accepted per session start so a compromised
// guest cannot forge repeated setup events. Caller holds s.mu.
func (s *Supervisor) applyGuestSetup(sess *sandboxSession, ev guest.Event) {
	if s.ended || sess.ended || !sess.setupPending {
		return
	}
	sess.setupPending = false
	sess.closeSetupLog()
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
	host.RecordWatchEvent(api.WatchEvent{
		Event:    watchKind,
		Session:  sess.id,
		Name:     sess.m.Name,
		Agent:    sess.m.Agent.Kind,
		Detail:   detail,
		Reason:   reason,
		ExitCode: &code,
	})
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
func (s *Supervisor) applyGuestSetupSkipped(sess *sandboxSession, ev guest.Event) {
	if s.ended || sess.ended || !sess.setupPending {
		return
	}
	sess.setupPending = false
	sess.closeSetupLog()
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
	defer s.mu.Unlock()
	for _, sess := range s.sessions {
		sess.closeSetupLog()
	}
}
