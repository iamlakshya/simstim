package supervisor

import (
	"context"
	"net"
	"os"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
)

func (s *Supervisor) closeChildSockets() {
	s.closeChildSocketsWithUnlink(true)
}

func (s *Supervisor) closeChildSocketsKeepFiles() {
	s.closeChildSocketsWithUnlink(false)
}

func (s *Supervisor) closeChildSocketsWithUnlink(unlink bool) {
	type childSock struct {
		id         string
		ln         net.Listener
		acceptDone chan struct{}
	}
	s.mu.Lock()
	var children []childSock
	for id, sess := range s.sessions {
		if id != s.id {
			children = append(children, childSock{id: sess.id, ln: sess.ln, acceptDone: sess.acceptDone})
		}
	}
	s.mu.Unlock()
	for _, child := range children {
		if child.ln != nil {
			if unlink {
				_ = child.ln.Close()
			} else {
				closeListenerKeepFile(child.ln)
			}
			if child.acceptDone != nil {
				<-child.acceptDone
			}
		}
		if unlink {
			_ = os.Remove(paths.Socket(child.id))
		}
	}
}

// finalizeChildrenLocked marks all committed child sessions ended according to
// sr and returns copies of their manifests to save. Caller holds s.mu.
func (s *Supervisor) finalizeChildrenLocked(sr stopRequest, now time.Time) []*host.Manifest {
	var out []*host.Manifest
	for id, sess := range s.sessions {
		if id == s.id || sess.starting {
			continue
		}
		sess.ended = true
		applyStopToManifest(sess.m, sr, now)
		cp := snapshotManifest(sess.m)
		out = append(out, &cp)
	}
	return out
}

// finalizeChildrenUnconfirmedLocked records a failed stop on committed child
// sessions while preserving their Run ownership fields. Caller holds s.mu.
func (s *Supervisor) finalizeChildrenUnconfirmedLocked(reason string, now time.Time) []*host.Manifest {
	code := 1
	var out []*host.Manifest
	for id, sess := range s.sessions {
		if id == s.id || sess.starting {
			continue
		}
		sess.ended = true
		sess.m.DebugUntil = nil
		sess.m.SSHConnections = 0
		sess.m.Run.StopUnconfirmed = true
		if sess.m.Run.BootID == "" {
			sess.m.Run.BootID = host.BootID()
		}
		sess.m.Status = host.Status{
			State:    host.StateErrored,
			Since:    now,
			ExitCode: &code,
			Source:   "system",
			Reason:   reason,
			Claimed:  false,
		}
		cp := snapshotManifest(sess.m)
		out = append(out, &cp)
	}
	return out
}

const extraAgentEgressTimeout = 5 * time.Second

func (s *Supervisor) allowAndRecordExtraAgent(kind string) {
	ag, ok := agents.Find(kind)
	if !ok || len(ag.Egress) == 0 {
		return
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	s.recordExtraAgent(kind)
	ctx, cancel := context.WithTimeout(context.Background(), extraAgentEgressTimeout)
	defer cancel()
	s.allowAgentEgress(ctx, kind)
}

func (s *Supervisor) allowAgentEgress(ctx context.Context, kind string) {
	if s.egress == nil {
		return
	}
	ag, ok := agents.Find(kind)
	if !ok {
		return
	}
	for _, h := range ag.Egress {
		if h == "" {
			continue
		}
		if err := s.egress.Allow(ctx, h); err != nil {
			// Model gateway hosts and locked hosts intentionally refuse direct Allow.
			s.log.Debug("joining agent egress host not directly allowed", "agent", kind, "host", h, "err", err)
		}
	}
}

func (s *Supervisor) recordExtraAgent(kind string) {
	s.mu.Lock()
	if s.m.Wall == nil || kind == s.m.Agent.Kind || slices.Contains(s.m.Wall.ExtraAgents, kind) {
		s.mu.Unlock()
		return
	}
	wallCopy := *s.m.Wall
	wallCopy.ExtraAgents = append(slices.Clone(s.m.Wall.ExtraAgents), kind)
	s.m.Wall = &wallCopy
	s.mu.Unlock()
	if err := s.saveOrMarkDirty(); err != nil && s.log != nil {
		s.log.Warn("manifest extra agent not saved", "agent", kind, "err", err)
	}
}
