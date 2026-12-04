package supervisor

import (
	"errors"
	"fmt"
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
// overwrite newer state with a stale copy. When last is true, the persistence
// owner is marked closed only after the final write succeeds so callers can
// retry a failed final save.
func (s *Supervisor) save(last bool) error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.closed {
		return nil
	}
	s.mu.Lock()
	cp := snapshotManifest(s.m)
	s.mu.Unlock()
	if err := cp.Save(); err != nil {
		return err
	}
	if last {
		s.closed = true
	}
	return nil
}

// saveFinalChild persists a finalized child session manifest under saveMu so
// concurrent child saves cannot race final teardown writes.
func (s *Supervisor) saveFinalChild(cp *host.Manifest) error {
	if cp == nil {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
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

// saveStrict persists the primary manifest and returns an error if the
// supervisor has closed, is stopping, or has ended, for transactional RPCs
// that must not report success without a durable write.
func (s *Supervisor) saveStrict() error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.closed {
		return errors.New("supervisor persistence is closed")
	}
	s.mu.Lock()
	if s.stopping || s.ended || s.m == nil {
		s.mu.Unlock()
		return errors.New("session is stopping or ended")
	}
	cp := snapshotManifest(s.m)
	s.mu.Unlock()
	return cp.Save()
}

// saveChildStrict persists a child session's manifest and returns an error if
// the supervisor or child session is closed, stopping, starting, ended or
// absent, so transactional RPCs never acknowledge an unpersisted update.
func (s *Supervisor) saveChildStrict(targetID string) error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.closed {
		return errors.New("supervisor persistence is closed")
	}
	s.mu.Lock()
	if s.stopping || s.ended {
		s.mu.Unlock()
		return errors.New("sandbox is stopping or ended")
	}
	sess := s.sessions[targetID]
	if sess == nil || sess.ended || sess.starting || sess.m == nil {
		s.mu.Unlock()
		return fmt.Errorf("session %s is no longer active", targetID)
	}
	cp := snapshotManifest(sess.m)
	s.mu.Unlock()
	return cp.Save()
}

// saveOrMarkDirty persists the primary manifest and restores s.dirty on error
// so tickLoop retries once a transient disk failure clears.
func (s *Supervisor) saveOrMarkDirty() error {
	err := s.save(false)
	if err != nil {
		s.mu.Lock()
		if !s.ended {
			s.dirty = true
		}
		s.mu.Unlock()
	}
	return err
}

// saveChildOrMarkDirty persists a child manifest and restores sess.dirty on
// error so tickLoop retries once a transient disk failure clears.
func (s *Supervisor) saveChildOrMarkDirty(targetID string) error {
	err := s.saveChild(targetID)
	if err != nil {
		s.mu.Lock()
		if sess := s.sessions[targetID]; sess != nil && !sess.ended {
			sess.dirty = true
		}
		s.mu.Unlock()
	}
	return err
}
