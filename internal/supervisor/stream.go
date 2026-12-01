package supervisor

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	streamOpenTimeout = 15 * time.Second
	bridgeDrainGrace  = 5 * time.Second
)

func isStreamRequest(op string) bool {
	return op == api.OpSFTP || op == api.OpSSHExec || op == api.OpSSHOpen || op == api.OpPort || op == "pull.bundle"
}

// bufferedConn wraps a net.Conn with a bufio.Reader so bytes already read
// during the TRequest handshake are not lost when switching to link framing.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) } //nolint:wrapcheck // net.Conn pass-through

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (s *Supervisor) resolveStreamSession(sessionID, argID string) (string, *proto.Error) {
	targetID := sessionID
	if argID != "" {
		if sessionID != s.id && argID != sessionID {
			return "", &proto.Error{Code: "not_found", Message: "session not in sandbox", Hint: "List sessions with ls."}
		}
		targetID = argID
	}
	s.mu.Lock()
	sess := s.sessions[targetID]
	ok := sess != nil && sess.m != nil
	s.mu.Unlock()
	if !ok {
		return "", &proto.Error{Code: "not_found", Message: "session not in sandbox", Hint: "List sessions with ls."}
	}
	return targetID, nil
}

// handleStreamRequest handles streaming ops ("sftp", "ssh.exec", "port",
// "ssh.open", "pull.bundle") on the session socket per isolation spec 10.5 and
// 17.7. After sending an OK TResponse, link-framed ops carry internal/link
// frames with link.BridgeOpener and AllowVersionMismatch, splicing the odd-ID
// client stream with the matching guest stream.
func (s *Supervisor) handleStreamRequest(sessionID string, conn net.Conn, r *bufio.Reader, w *proto.Writer, req proto.Request) bool {
	if req.Op == "pull.bundle" {
		return s.handlePullBundle(sessionID, conn, w, req)
	}
	if req.Op == api.OpSSHOpen {
		return s.handleSSHOpen(sessionID, r, w, req)
	}
	fail := func(code, msg, hint string) bool {
		_ = w.WriteJSON(proto.TResponse, proto.Response{
			ID:    req.ID,
			Error: &proto.Error{Code: code, Message: msg, Hint: hint},
		})
		return false
	}
	if s.link == nil {
		return fail("sandbox_stopped", "the sandbox link is not running", "Resume the session and try again.")
	}

	var kind link.Kind
	var guestHdr, cliHdr any
	var auditEvent, auditDetail string
	var targetID string
	var granted *portGrant

	switch req.Op {
	case api.OpSFTP:
		var a api.SessionStreamArgs
		if len(req.Args) > 0 {
			if err := json.Unmarshal(req.Args, &a); err != nil {
				return fail("bad_request", "the sftp request is not valid JSON", "Update the client.")
			}
		}
		var perr *proto.Error
		targetID, perr = s.resolveStreamSession(sessionID, a.ID)
		if perr != nil {
			return fail(perr.Code, perr.Message, perr.Hint)
		}
		kind = link.KindSFTP
		guestHdr = guest.SFTPHeader{Session: targetID}
		auditEvent = "sftp_open"
	case api.OpSSHExec:
		var a api.SSHExecStreamArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			return fail("bad_request", "the ssh.exec request is not valid JSON", "Update the client.")
		}
		var perr *proto.Error
		targetID, perr = s.resolveStreamSession(sessionID, a.ID)
		if perr != nil {
			return fail(perr.Code, perr.Message, perr.Hint)
		}
		execID := randomStreamID()
		kind = link.KindExec
		guestHdr = guest.ExecHeader{ID: execID, Session: targetID, Mode: "ssh", SSH: &a.Exec}
		cliHdr = guest.ExecHeader{ID: execID}
		auditEvent = "exec_open"
		if a.Exec.Command != "" {
			auditDetail = api.CleanText(a.Exec.Command, 120)
		} else {
			auditDetail = "shell"
		}
	case api.OpPort:
		var a api.PortStreamArgs
		if err := json.Unmarshal(req.Args, &a); err != nil || a.Port < 1 || a.Port > 65535 {
			return fail("bad_request", "a TCP port between 1 and 65535 is needed", "Pass a valid port number.")
		}
		var perr *proto.Error
		targetID, perr = s.resolveStreamSession(sessionID, a.ID)
		if perr != nil {
			return fail(perr.Code, perr.Message, perr.Hint)
		}
		s.portMu.Lock()
		if !s.portsClosed {
			granted = s.portGrants[a.Port]
		}
		s.portMu.Unlock()
		if granted == nil || !granted.trackIfOpen(conn) {
			s.mu.Lock()
			name := s.m.Name
			if sess := s.sessions[targetID]; sess != nil && sess.m != nil && sess.m.Name != "" {
				name = sess.m.Name
			}
			s.mu.Unlock()
			s.audit.Record(AuditEntry{Event: "port_refused", Session: targetID, Detail: fmt.Sprintf("port %d not granted", a.Port)})
			return fail("port_not_granted",
				fmt.Sprintf("port %d is not granted on %s", a.Port, name),
				fmt.Sprintf("%s policy allow port %d (or %s forward)", brand.Name, a.Port, brand.Name))
		}
		defer granted.untrack(conn)
		kind = link.KindPort
		guestHdr = guest.PortHeader{Port: a.Port}
		cliHdr = guest.PortHeader{Port: a.Port}
		auditEvent = "port_connect"
		auditDetail = fmt.Sprintf("port %d via ssh-proxy", a.Port)
	default:
		return fail("unknown_op", "unknown stream request "+req.Op, "Update the host helper.")
	}

	ctx, cancel := context.WithTimeout(context.Background(), streamOpenTimeout)
	guestSt, err := s.link.Open(ctx, kind, guestHdr)
	cancel()
	if err != nil {
		return fail("session_gone", "could not open guest "+string(kind)+" stream: "+err.Error(), "Check the session status with ls.")
	}
	if err := w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true}); err != nil {
		_ = guestSt.Close()
		return true
	}

	cliLink := link.New(&bufferedConn{Conn: conn, r: r}, link.Supervisor, link.Options{
		Opener:               link.BridgeOpener,
		AllowVersionMismatch: true,
		MaxSupervisorStreams: 4,
		MaxGuestStreams:      1,
	})
	octx, ocancel := context.WithTimeout(context.Background(), streamOpenTimeout)
	cliSt, err := cliLink.Open(octx, kind, cliHdr)
	ocancel()
	if err != nil {
		s.log.Warn("open client bridge stream failed", "kind", kind, "err", err)
		_ = guestSt.Close()
		_ = cliLink.Close()
		return true
	}

	s.audit.Record(AuditEntry{Event: auditEvent, Session: targetID, Detail: auditDetail})
	spliceBridgeStreams(cliSt, guestSt)
	_ = guestSt.Close()
	_ = cliSt.Close()
	_ = cliLink.Close()
	return true
}

// spliceBridgeStreams relays bytes between cliSt (client-facing link) and
// guestSt (guest-facing link). A write half-close propagates via CloseWrite; a
// full close from the client immediately closes guestSt so the guest tears
// down SFTP or kills an exec command (spec 10.5). When the guest ends first
// (for example a fast exec command exiting immediately), the supervisor sends
// CloseWrite and waits up to bridgeDrainGrace for the client to accept, drain
// and close its stream before tearing down cliLink.
func spliceBridgeStreams(cliSt, guestSt *link.Stream) {
	clientDone := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer close(clientDone)
		copyOneWay(guestSt, cliSt)
		if cliSt.PeerGone() {
			_ = guestSt.Close()
		}
	}()
	go func() {
		defer wg.Done()
		copyOneWay(cliSt, guestSt)
		timer := time.NewTimer(bridgeDrainGrace)
		defer timer.Stop()
		select {
		case <-clientDone:
		case <-timer.C:
			_ = cliSt.Close()
		}
	}()
	wg.Wait()
}

func randomStreamID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// handleSSHOpen tracks one open ssh-proxy connection for this sandbox (spec
// 17.7). It records ssh_open in audit.jsonl and updates SSHConnections on the
// session's manifest before acknowledging OK, then holds the connection open
// until EOF (disconnect or supervisor shutdown) so counts stay exact even if
// the client crashes.
func (s *Supervisor) handleSSHOpen(sessionID string, r *bufio.Reader, w *proto.Writer, req proto.Request) bool {
	var a api.SessionStreamArgs
	_ = json.Unmarshal(req.Args, &a)
	targetID := s.resolveSSHTarget(sessionID, a.ID)

	s.sshOpen.Add(1)
	s.adjustSSHConnections(targetID, +1)
	s.audit.Record(AuditEntry{Event: "ssh_open", Session: targetID})
	defer func() {
		s.sshOpen.Add(-1)
		s.adjustSSHConnections(targetID, -1)
		s.audit.Record(AuditEntry{Event: "ssh_close", Session: targetID})
	}()

	if err := w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true}); err != nil {
		return true
	}
	_, _ = io.Copy(io.Discard, r)
	return true
}

func (s *Supervisor) resolveSSHTarget(sessionID, id string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id != "" && s.sessions[id] != nil {
		return id
	}
	if sessionID != "" && s.sessions[sessionID] != nil {
		return sessionID
	}
	return s.id
}

func (s *Supervisor) adjustSSHConnections(targetID string, delta int) {
	s.mu.Lock()
	if s.stopping || s.ended {
		s.mu.Unlock()
		return
	}
	sess := s.sessions[targetID]
	if sess == nil || sess.ended {
		s.mu.Unlock()
		return
	}
	sess.sshOpen = max(sess.sshOpen+delta, 0)
	sess.m.SSHConnections = sess.sshOpen
	s.mu.Unlock()

	if targetID == s.id {
		if err := s.save(false); err != nil {
			s.log.Warn("manifest not saved after ssh connection change", "err", err)
		}
		return
	}
	if err := s.saveChild(targetID); err != nil {
		s.log.Warn("child manifest not saved after ssh connection change", "session", targetID, "err", err)
	}
}

// saveChild writes a child session's manifest serialized under s.saveMu so
// concurrent ssh.open/ssh.close saves stay ordered and never overwrite a final
// stopped or exited child manifest.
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
	if sess == nil || sess.ended || sess.m == nil {
		s.mu.Unlock()
		return nil
	}
	cp := snapshotManifest(sess.m)
	s.mu.Unlock()
	return cp.Save()
}
