package supervisor

import "time"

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
