package supervisor

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

// handlePorts queries guest init over ctl ("ports") so listeners from every
// process in the sandbox (agents, spawned shells, exec/ssh-proxy commands and
// backgrounded servers) are reported across all walls including microvms where
// the unprivileged guest holder cannot inspect agent /proc/<pid>/fd. Older
// guest inits without CtlPorts fall back to the guest holder stream.
func (s *Supervisor) handlePorts(sessionID string, w *proto.Writer, req proto.Request) {
	s.mu.Lock()
	useCtl := s.guestCtlPorts
	s.mu.Unlock()
	if !useCtl {
		s.forwardHolderRequest(sessionID, w, req)
		return
	}
	fail := func(code, msg, hint string) {
		_ = w.WriteJSON(proto.TResponse, proto.Response{
			ID:    req.ID,
			Error: &proto.Error{Code: code, Message: msg, Hint: hint},
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	resp, err := s.ctlCall(ctx, "ports", nil)
	cancel()
	if err != nil {
		fail("session_gone", "the guest init did not answer ports", "Check the session status with ls.")
		return
	}
	if !resp.OK {
		if resp.Error != nil && resp.Error.Code == "unknown_op" {
			s.forwardHolderRequest(sessionID, w, req)
			return
		}
		_ = w.WriteJSON(proto.TResponse, proto.Response{
			ID:    req.ID,
			Error: cleanGuestError(resp.Error, "guest", "the guest ports request failed", "Try again."),
		})
		return
	}
	var ports []api.Port
	if len(resp.Result) == 0 || json.Unmarshal(resp.Result, &ports) != nil {
		fail("protocol", "invalid port list from guest init", "Try again.")
		return
	}
	merged := s.mergePorts(cleanPorts(ports))
	res, _ := json.Marshal(merged)
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
}

// mergePorts annotates guest-claimed listening ports with Claimed: true and
// merges them with the supervisor's active port grants (spec 7.4).
func (s *Supervisor) mergePorts(claimed []api.Port) []api.Port {
	byPort := make(map[int]api.Port, len(claimed))
	for _, p := range claimed {
		p.Claimed = !s.isWallNone()
		byPort[p.Port] = p
	}
	s.portMu.Lock()
	for port, g := range s.portGrants {
		entry, ok := byPort[port]
		if !ok {
			entry = api.Port{Port: port, Address: "127.0.0.1"}
		}
		entry.Granted = true
		entry.Socket = g.socket
		byPort[port] = entry
	}
	s.portMu.Unlock()

	out := make([]api.Port, 0, len(byPort))
	for _, p := range byPort {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// grantedPortsLocked returns active granted ports sorted ascending. Caller holds s.portMu.
func (s *Supervisor) grantedPortsLocked() []int {
	if len(s.portGrants) == 0 {
		return nil
	}
	out := make([]int, 0, len(s.portGrants))
	for p := range s.portGrants {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func (s *Supervisor) publishGrantedPortsLocked() {
	granted := s.grantedPortsLocked()
	s.mu.Lock()
	if s.m != nil {
		s.m.GrantedPorts = granted
	}
	s.mu.Unlock()
}

func (s *Supervisor) persistGrantedPorts(persist bool) {
	if !persist {
		return
	}
	if err := s.saveOrMarkDirty(); err != nil && s.log != nil {
		s.log.Warn("manifest not saved after port grant change", "err", err)
	}
}
