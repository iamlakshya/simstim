package supervisor

import (
	"time"

	"github.com/iamlakshya/simstim/internal/host"
)

func (s *Supervisor) maxRunDuration() time.Duration {
	if s.opt.MaxRun > 0 {
		return s.opt.MaxRun
	}
	if s.m != nil && s.m.Limits.MaxRunSeconds > 0 {
		return time.Duration(s.m.Limits.MaxRunSeconds) * time.Second
	}
	return 0
}

// startMaxRunTimer arms sandbox.max_run for this sandbox start (spec 17.6).
// When the limit elapses, the supervisor stops the sandbox, keeps its work,
// and raises sandbox_stopped with reason "max_run".
func (s *Supervisor) startMaxRunTimer() func() {
	d := s.maxRunDuration()
	if d <= 0 {
		return func() {}
	}
	t := time.AfterFunc(d, func() {
		s.mu.Lock()
		if s.ended || s.stopping {
			s.mu.Unlock()
			return
		}
		if s.pausing {
			s.maxRunPending = true
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		s.log.Info("sandbox reached max_run, stopping", "max_run", d)
		s.requestStopKind(stopKindMaxRun, "max_run", true)
	})
	return func() { t.Stop() }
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
