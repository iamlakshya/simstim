package supervisor

import (
	"maps"
	"slices"

	"github.com/iamlakshya/simstim/internal/host"
)

// snapshotManifest returns a copy of m safe to marshal or save after releasing
// s.mu. Callers must hold s.mu.
func snapshotManifest(m *host.Manifest) host.Manifest {
	cp := *m
	if m.Wall != nil {
		w := *m.Wall
		cp.Wall = &w
	}
	if m.Usage != nil {
		cp.Usage = m.Usage.Clone()
	}
	if m.Guest != nil {
		g := *m.Guest
		g.Ports = slices.Clone(g.Ports)
		if g.Mem != nil {
			mem := *g.Mem
			g.Mem = &mem
		}
		cp.Guest = &g
	}
	cp.Agent.IDHistory = slices.Clone(m.Agent.IDHistory)
	cp.Labels = maps.Clone(m.Labels)
	cp.GrantedPorts = slices.Clone(m.GrantedPorts)
	cp.MissingSecrets = slices.Clone(m.MissingSecrets)
	cp.Pulled = slices.Clone(m.Pulled)
	cp.Held = slices.Clone(m.Held)
	return cp
}

// save snapshots the latest manifest under saveMu so concurrent writers never
// overwrite newer state with a stale copy.
func (s *Supervisor) save(last bool) error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.closed {
		return nil
	}
	s.mu.Lock()
	cp := snapshotManifest(s.m)
	s.mu.Unlock()
	s.closed = last
	return cp.Save()
}

// saveChild writes a child session's manifest serialized under s.saveMu so
// concurrent ssh.open/ssh.close and event saves stay ordered and never
// overwrite a final stopped or exited child manifest.
func (s *Supervisor) saveChild(targetID string) error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.closed {
		return nil
	}
	s.mu.Lock()
	if s.stopping || s.ended {
		s.mu.Unlock()
		return nil
	}
	sess := s.sessions[targetID]
	if sess == nil || sess.ended || sess.starting || sess.m == nil {
		s.mu.Unlock()
		return nil
	}
	cp := snapshotManifest(sess.m)
	s.mu.Unlock()
	return cp.Save()
}
