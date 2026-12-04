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
	"slices"
	"strings"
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
	ok := sess != nil && !sess.starting && sess.m != nil
	s.mu.Unlock()
	if !ok {
		return "", &proto.Error{Code: "not_found", Message: "session not in sandbox", Hint: "List sessions with ls."}
	}
	return targetID, nil
}

type streamOpenSpec struct {
	kind        link.Kind
	guestHdr    any
	cliHdr      any
	auditEvent  string
	auditDetail string
	targetID    string
	granted     *portGrant
	clearEnv    map[string]string
}

func (s *Supervisor) prepareStreamOpen(sessionID string, conn net.Conn, req proto.Request) (streamOpenSpec, *proto.Error) {
	switch req.Op {
	case api.OpSFTP:
		var a api.SessionStreamArgs
		if len(req.Args) > 0 {
			if err := json.Unmarshal(req.Args, &a); err != nil {
				return streamOpenSpec{}, &proto.Error{Code: "bad_request", Message: "the sftp request is not valid JSON", Hint: "Update the client."}
			}
		}
		targetID, perr := s.resolveStreamSession(sessionID, a.ID)
		if perr != nil {
			return streamOpenSpec{}, perr
		}
		return streamOpenSpec{
			kind:       link.KindSFTP,
			guestHdr:   guest.SFTPHeader{Session: targetID},
			auditEvent: "sftp_open",
			targetID:   targetID,
		}, nil
	case api.OpSSHExec:
		var a api.SSHExecStreamArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			return streamOpenSpec{}, &proto.Error{Code: "bad_request", Message: "the ssh.exec request is not valid JSON", Hint: "Update the client."}
		}
		targetID, perr := s.resolveStreamSession(sessionID, a.ID)
		if perr != nil {
			return streamOpenSpec{}, perr
		}
		a.Exec.Env = s.sanitizeSSHExecEnv(a.Exec.Env)
		execID := randomStreamID()
		auditDetail := "shell"
		if a.Exec.Command != "" {
			auditDetail = api.CleanText(a.Exec.Command, 120)
		}
		return streamOpenSpec{
			kind:        link.KindExec,
			guestHdr:    guest.ExecHeader{ID: execID, Session: targetID, Mode: "ssh", SSH: &a.Exec},
			cliHdr:      guest.ExecHeader{ID: execID},
			auditEvent:  "exec_open",
			auditDetail: auditDetail,
			targetID:    targetID,
			clearEnv:    a.Exec.Env,
		}, nil
	case api.OpPort:
		return s.preparePortStreamOpen(sessionID, conn, req.Args)
	default:
		return streamOpenSpec{}, &proto.Error{Code: "unknown_op", Message: "unknown stream request " + req.Op, Hint: "Update the host helper."}
	}
}

func (s *Supervisor) preparePortStreamOpen(sessionID string, conn net.Conn, rawArgs json.RawMessage) (streamOpenSpec, *proto.Error) {
	var a api.PortStreamArgs
	if err := json.Unmarshal(rawArgs, &a); err != nil || a.Port < 1 || a.Port > 65535 {
		return streamOpenSpec{}, &proto.Error{Code: "bad_request", Message: "a TCP port between 1 and 65535 is needed", Hint: "Pass a valid port number."}
	}
	targetID, perr := s.resolveStreamSession(sessionID, a.ID)
	if perr != nil {
		return streamOpenSpec{}, perr
	}
	s.portMu.Lock()
	var granted *portGrant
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
		return streamOpenSpec{}, &proto.Error{
			Code:    "port_not_granted",
			Message: fmt.Sprintf("port %d is not granted on %s", a.Port, name),
			Hint:    fmt.Sprintf("%s policy allow port %d, or %s forward", brand.Name, a.Port, brand.Name),
		}
	}
	return streamOpenSpec{
		kind:        link.KindPort,
		guestHdr:    guest.PortHeader{Port: a.Port},
		cliHdr:      guest.PortHeader{Port: a.Port},
		auditEvent:  "port_connect",
		auditDetail: fmt.Sprintf("port %d via ssh-proxy", a.Port),
		targetID:    targetID,
		granted:     granted,
	}, nil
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
		writeResponseError(w, req.ID, code, msg, hint)
		return false
	}
	if s.link == nil {
		return fail("sandbox_stopped", "the sandbox link is not running", "Resume the session and try again.")
	}

	spec, perr := s.prepareStreamOpen(sessionID, conn, req)
	if perr != nil {
		writeResponse(w, req.ID, nil, perr)
		return false
	}
	if spec.granted != nil {
		defer spec.granted.untrack(conn)
	}

	ctx, cancel := context.WithTimeout(context.Background(), streamOpenTimeout)
	guestSt, err := s.link.Open(ctx, spec.kind, spec.guestHdr)
	cancel()
	clear(spec.clearEnv)
	if err != nil {
		return fail("session_gone", "could not open guest "+string(spec.kind)+" stream: "+err.Error(), "Check the session status with ls.")
	}
	if spec.granted != nil {
		if !spec.granted.trackStream(guestSt) {
			_ = guestSt.CloseRefused()
			return fail("port_not_granted", "port grant was revoked", "Re-grant the port and try again.")
		}
		defer spec.granted.untrackStream(guestSt)
	}
	if err := w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true}); err != nil {
		_ = guestSt.Close()
		return true
	}

	cliLink := link.New(&bufferedConn{Conn: conn, r: r}, link.Supervisor, link.Options{
		Opener:               link.BridgeOpener(),
		AllowVersionMismatch: true,
		MaxSupervisorStreams: 4,
		MaxGuestStreams:      1,
	})
	octx, ocancel := context.WithTimeout(context.Background(), streamOpenTimeout)
	cliSt, err := cliLink.Open(octx, spec.kind, spec.cliHdr)
	ocancel()
	if err != nil {
		s.log.Warn("open client bridge stream failed", "kind", spec.kind, "err", err)
		_ = guestSt.Close()
		_ = cliLink.Close()
		return true
	}

	s.audit.Record(AuditEntry{Event: spec.auditEvent, Session: spec.targetID, Detail: spec.auditDetail})
	spliceBridgeStreams(cliSt, guestSt)
	_ = guestSt.Close()
	_ = cliSt.Close()
	_ = cliLink.Close()
	return true
}

// spliceBridgeStreams relays bytes between cliSt (client-facing link) and
// guestSt (guest-facing link). A write half-close propagates via CloseWrite; a
// full close or disconnect from the client (even after a write half-close)
// immediately closes guestSt so the guest tears down SFTP or kills an exec
// command (spec 10.5). When the guest ends first (for example a fast exec
// command exiting immediately), the supervisor sends CloseWrite and waits up to
// bridgeDrainGrace for the client to accept, drain and close its stream before
// tearing down cliLink.
func spliceBridgeStreams(cliSt, guestSt *link.Stream) {
	watchCtx, cancelWatch := context.WithCancel(context.Background())
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		if cliSt.WaitPeerGone(watchCtx) {
			_ = guestSt.Close()
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyOneWay(guestSt, cliSt)
	}()
	go func() {
		defer wg.Done()
		copyOneWay(cliSt, guestSt)
		timer := time.NewTimer(bridgeDrainGrace)
		defer timer.Stop()
		select {
		case <-watchDone:
		case <-timer.C:
			_ = cliSt.Close()
		}
	}()
	wg.Wait()
	cancelWatch()
	<-watchDone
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
	if len(req.Args) > 0 {
		if err := json.Unmarshal(req.Args, &a); err != nil {
			writeResponseError(w, req.ID, "bad_request", "the ssh.open request is not valid JSON", "Update the client.")
			return false
		}
	}
	targetID, perr := s.resolveStreamSession(sessionID, a.ID)
	if perr != nil {
		writeResponse(w, req.ID, nil, perr)
		return false
	}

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
		if err := s.saveOrMarkDirty(); err != nil {
			s.log.Warn("manifest not saved after ssh connection change", "err", err)
		}
		return
	}
	if err := s.saveChildOrMarkDirty(targetID); err != nil {
		s.log.Warn("child manifest not saved after ssh connection change", "session", targetID, "err", err)
	}
}

// sanitizeSSHExecEnv drops protected identity variables and, on sandboxed walls,
// any variable bound to the egress gateway, SSH agent or classifier so exec env
// overrides cannot shadow placeholders or leak protected keys.
func (s *Supervisor) sanitizeSSHExecEnv(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	s.mu.Lock()
	var (
		sandboxed     bool
		boundNames    []string
		sshKeys       []string
		classifierKey string
	)
	if s.m != nil && s.m.Wall != nil && s.m.Wall.Level != "" && s.m.Wall.Level != api.LevelNone {
		sandboxed = true
		for _, b := range s.m.Wall.BoundSecrets {
			boundNames = append(boundNames, b.Name)
		}
		sshKeys = slices.Clone(s.m.Wall.SSHKeys)
		classifierKey = strings.TrimSpace(s.m.Wall.ClassifierKey)
	}
	s.mu.Unlock()

	out := make(map[string]string, len(in))
	for k, v := range in {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) || strings.HasPrefix(k, brand.EnvPrefix()) {
			continue
		}
		if sandboxed && (slices.Contains(boundNames, k) || slices.Contains(sshKeys, k) || (classifierKey != "" && k == classifierKey)) {
			continue
		}
		out[k] = v
	}
	clear(in)
	if len(out) == 0 {
		return nil
	}
	return out
}
