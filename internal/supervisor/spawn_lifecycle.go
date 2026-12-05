package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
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
	s.childSocketsClosed = true
	s.childSocketsUnlink = unlink
	var children []childSock
	for id, sess := range s.sessions {
		if id != s.id {
			children = append(children, childSock{id: sess.id, ln: sess.ln, acceptDone: sess.acceptDone})
			sess.ln = nil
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

// retainFailedRollbackChild preserves tracking ownership of child when a
// rollback kill_session failed so later kill or sandbox teardown handles its
// manifest and listener. If child sockets were already closed by shutdown (or
// child was displaced from s.sessions), ln is closed immediately instead of
// leaking.
func (s *Supervisor) retainFailedRollbackChild(id string, child *sandboxSession, sock string, ln net.Listener) {
	startLoop := false
	var closeLateLn net.Listener
	unlinkLate := false
	s.mu.Lock()
	if s.sessions[id] == child {
		child.starting = false
		if ln != nil && child.ln == nil {
			child.ln = ln
		}
		if s.childSocketsClosed && child.ln != nil {
			closeLateLn = child.ln
			child.ln = nil
			unlinkLate = s.childSocketsUnlink
		} else {
			startLoop = !s.stopping && !s.ended && child.ln != nil && child.acceptDone == nil
		}
	} else if ln != nil {
		closeLateLn = ln
		unlinkLate = true
	}
	s.mu.Unlock()
	if closeLateLn != nil {
		if unlinkLate {
			_ = closeLateLn.Close()
			if sock != "" {
				_ = os.Remove(sock)
			}
		} else {
			closeListenerKeepFile(closeLateLn)
		}
	}
	if startLoop {
		s.startChildAcceptLoop(child)
	}
}

// writeSpawnRollbackError writes a spawn failure response. When rbErr is
// non-nil (meaning rollback could not confirm that the guest child stopped and
// the supervisor retained tracking ownership), it attaches host.SpawnRetainedData
// in proto.Error.Data so callers preserve the child's session directory and
// recovery manifest instead of deleting it.
func (s *Supervisor) writeSpawnRollbackError(
	w *proto.Writer,
	reqID uint64,
	code, msg, defaultHint string,
	rbErr error,
	child *sandboxSession,
	id, primaryUnit string,
) {
	if rbErr == nil {
		writeResponseError(w, reqID, code, msg, defaultHint)
		return
	}
	fullMsg := msg + "; rollback failed: " + rbErr.Error()
	retained := host.SpawnRetainedData{
		Retained:  true,
		ID:        id,
		SandboxOf: s.id,
		HolderPID: os.Getpid(),
		Unit:      primaryUnit,
		BootID:    host.BootID(),
		State:     host.StateStarting,
		Reason:    api.CleanText(fullMsg, maxReasonRunes),
	}
	s.mu.Lock()
	if child != nil && child.m != nil {
		if child.m.Run.HolderPID > 0 {
			retained.HolderPID = child.m.Run.HolderPID
		}
		if child.m.Run.AgentPID > 0 {
			retained.AgentPID = child.m.Run.AgentPID
		}
		if child.m.Run.Unit != "" {
			retained.Unit = child.m.Run.Unit
		}
		if child.m.Run.Socket != "" {
			retained.Socket = child.m.Run.Socket
		}
		if child.m.Run.BootID != "" {
			retained.BootID = child.m.Run.BootID
		}
		if !child.m.Run.StartedAt.IsZero() {
			retained.StartedAt = child.m.Run.StartedAt
		}
		if child.m.Status.State != "" {
			retained.State = child.m.Status.State
		}
	}
	s.mu.Unlock()
	data, _ := json.Marshal(retained)
	writeResponse(w, reqID, nil, &proto.Error{
		Code:    code,
		Message: fullMsg,
		Hint:    fmt.Sprintf("Check ls and stop or kill session %s (or sandbox %s) before retrying.", id, s.id),
		Data:    data,
	})
}
