package supervisor

import (
	"os"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/host"
)

func (s *Supervisor) newAlertDispatcher() *alerts.Dispatcher {
	home, _ := os.UserHomeDir()
	return alerts.New(alerts.Options{
		Path:   s.opt.AlertsPath,
		Env:    os.Environ(),
		Dir:    home,
		Logger: s.log,
	})
}

func (s *Supervisor) initAlerts() {
	d := s.newAlertDispatcher()
	s.mu.Lock()
	s.alerts = d
	s.mu.Unlock()
}

func (s *Supervisor) notifyStarted(restored bool) {
	s.mu.Lock()
	d := s.alerts
	kind := alerts.Started
	if restored {
		kind = alerts.Restored
	}
	ev := s.makeAlert(kind)
	var downgradeEv *alerts.Event
	if !restored && s.m.Wall != nil && s.m.Wall.DowngradedFrom != "" {
		dev := s.makeAlert(alerts.WallDowngraded)
		dev.Usage = host.WallDowngradeDetail(s.m.Wall)
		downgradeEv = &dev
	}
	var exposedEv *alerts.Event
	if !restored && s.m.Wall != nil && len(s.m.Wall.ExposedSecrets) > 0 {
		eev := s.makeAlert(alerts.SecretExposed)
		eev.Usage = strings.Join(s.m.Wall.ExposedSecrets, ", ")
		exposedEv = &eev
	}
	s.mu.Unlock()
	if d != nil {
		d.Notify(ev)
		if downgradeEv != nil {
			d.Notify(*downgradeEv)
		}
		if exposedEv != nil {
			d.Notify(*exposedEv)
		}
	}
}

func (s *Supervisor) closeAlerts() {
	s.mu.Lock()
	d := s.alerts
	s.mu.Unlock()
	if d != nil {
		d.Close(2 * time.Second)
	}
}

// makeAlert builds an alert event for the primary session. Caller holds s.mu.
func (s *Supervisor) makeAlert(kind string) alerts.Event {
	return s.makeSessionAlert(s.m, kind)
}

func (s *Supervisor) makeSessionAlert(m *host.Manifest, kind string) alerts.Event {
	return alerts.Event{
		Event:   kind,
		Session: alerts.Session{ID: m.ID, Name: m.Name, Agent: m.Agent.Kind, Dir: m.Cwd},
	}
}

func (s *Supervisor) alertEvent(kind string) {
	if s.alerts != nil {
		s.alerts.Notify(s.makeAlert(kind))
	}
}

func (s *Supervisor) alertMemory(usage string) {
	if s.alerts != nil {
		ev := s.makeAlert(alerts.Memory)
		ev.Usage = usage
		s.alerts.Notify(ev)
	}
}

func (s *Supervisor) alertEnded(code int, sig string, oom bool) {
	if s.alerts == nil {
		return
	}
	kind := alerts.Exited
	switch {
	case oom:
		kind = alerts.OOM
	case code != 0 || sig != "":
		kind = alerts.Failed
	}
	ev := s.makeAlert(kind)
	ev.ExitCode, ev.Signal = &code, sig
	s.alerts.Notify(ev)
}

func (s *Supervisor) noteTyping(p []byte) {
	if s.alerts != nil && host.PersonTyped(p) {
		s.alerts.Typed()
	}
}
