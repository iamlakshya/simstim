package supervisor

import (
	"fmt"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
)

// applyGuestSetup records setup_done or setup_failed from the guest holder's
// setup-status pipe when the supervisor requested a setup or resume script.
// At most one setup outcome is accepted per session start so a compromised
// guest cannot forge repeated setup events. Caller holds s.mu.
func (s *Supervisor) applyGuestSetup(sess *sandboxSession, ev guest.Event) {
	if s.ended || sess.ended || !sess.setupPending {
		return
	}
	sess.setupPending = false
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
