package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

const (
	// maxGuestControlFrame caps non-output frames coming back from the guest
	// holder stream (spec 5.3). TOutput and TSnapshot carry raw terminal bytes
	// up to proto.MaxFrame.
	maxGuestControlFrame = 64 << 10
	// sessionHelloTimeout bounds waiting for the client's THello handshake on
	// the session socket so idle peers cannot pin goroutines or connection slots.
	sessionHelloTimeout = 5 * time.Second
	// sessionIdleReadTimeout bounds how long an authenticated post-hello peer
	// may remain idle between ordinary RPC requests.
	sessionIdleReadTimeout = 30 * time.Second
	// sessionWriteTimeout bounds ordinary RPC response and pong writes so a
	// non-reading client cannot pin a supervisor goroutine indefinitely.
	sessionWriteTimeout = 10 * time.Second
	// maxSupervisorConns caps concurrent accepted connections on primary and
	// child session sockets.
	maxSupervisorConns = 256
	// maxLimitedConns caps concurrent rejected inside-session peers so they
	// cannot exhaust maxSupervisorConns for trusted host clients.
	maxLimitedConns = 16
	// maxLimitedPings caps TPing frames answered for a limited peer within its
	// single fixed deadline.
	maxLimitedPings = 4
)

func (s *Supervisor) helloTimeout() time.Duration {
	if s.helloTimeoutOverride > 0 {
		return s.helloTimeoutOverride
	}
	return sessionHelloTimeout
}

func (s *Supervisor) idleTimeout() time.Duration {
	if s.idleTimeoutOverride > 0 {
		return s.idleTimeoutOverride
	}
	return sessionIdleReadTimeout
}

func (s *Supervisor) writeTimeout() time.Duration {
	if s.writeTimeoutOverride > 0 {
		return s.writeTimeoutOverride
	}
	return sessionWriteTimeout
}

func (s *Supervisor) maxConns() int {
	if s.maxConnsOverride > 0 {
		return s.maxConnsOverride
	}
	return maxSupervisorConns
}

func (s *Supervisor) maxLimited() int {
	if s.maxLimitedOverride > 0 {
		return s.maxLimitedOverride
	}
	return maxLimitedConns
}

func (s *Supervisor) acquireLimitedConn() bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.limitedConns >= s.maxLimited() {
		return false
	}
	s.limitedConns++
	return true
}

func (s *Supervisor) releaseLimitedConn() {
	s.connMu.Lock()
	if s.limitedConns > 0 {
		s.limitedConns--
	}
	s.connMu.Unlock()
}

type boundedConnWriter struct {
	conn    net.Conn
	timeout time.Duration
	enabled atomic.Bool
}

func (bw *boundedConnWriter) disable() {
	bw.enabled.Store(false)
	if bw.conn != nil {
		_ = bw.conn.SetWriteDeadline(time.Time{})
	}
}

func (bw *boundedConnWriter) Write(p []byte) (int, error) {
	if bw.enabled.Load() && bw.conn != nil && bw.timeout > 0 {
		_ = bw.conn.SetWriteDeadline(time.Now().Add(bw.timeout))
		defer func() { _ = bw.conn.SetWriteDeadline(time.Time{}) }()
	}
	return bw.conn.Write(p) //nolint:wrapcheck // net.Conn pass-through
}

func writeResponse(w *proto.Writer, id uint64, v any, perr *proto.Error) {
	resp := proto.Response{ID: id, OK: perr == nil, Error: perr}
	if perr == nil && v != nil {
		resp.Result, _ = json.Marshal(v)
	}
	_ = w.WriteJSON(proto.TResponse, resp)
}

func writeResponseError(w *proto.Writer, id uint64, code, msg, hint string) {
	writeResponse(w, id, nil, &proto.Error{Code: code, Message: msg, Hint: hint})
}

func (s *Supervisor) fullPeer(conn net.Conn) bool {
	return !s.peerCheck || host.PeerOutside(s.id, conn)
}

func (s *Supervisor) serveConn(conn net.Conn) {
	s.serveSessionConn(s.id, conn)
}

func (s *Supervisor) handshakeSessionPeer(conn net.Conn, r *bufio.Reader, w *proto.Writer) (full, ok bool) {
	_ = conn.SetDeadline(time.Now().Add(s.helloTimeout()))
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.THello {
		return false, false
	}
	var hello proto.Hello
	if json.Unmarshal(f.Payload, &hello) != nil || hello.Check(version.Protocol) != nil {
		_ = w.WriteJSON(proto.TError, proto.Error{Code: "protocol", Message: "incompatible client", Hint: "Update the client."})
		return false, false
	}
	full = s.fullPeer(conn)
	if !full && !s.acquireLimitedConn() {
		return false, false
	}
	if err := w.WriteJSON(proto.THello, proto.Hello{
		Magic:    proto.Magic,
		Protocol: version.Protocol,
		Version:  version.Version,
		Role:     "supervisor",
		Features: []string{"put", "port.grant", api.OpPort, "sftp", "ssh.exec", api.FeatureSSHOpen, "arm", "spawn", "stop", api.FeatureKeepMemory, "pull.bundle", "pulled", api.FeatureSSHKey, api.FeaturePolicy, api.FeaturePolicyCheck, api.FeaturePolicyReplace, api.FeatureFork, api.FeatureRewind, api.FeatureImageSave},
	}); err != nil {
		if !full {
			s.releaseLimitedConn()
		}
		return false, false
	}
	_ = conn.SetDeadline(time.Time{})
	return full, true
}

func (s *Supervisor) serveSessionConn(sessionID string, conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReaderSize(conn, 64<<10)
	dw := &boundedConnWriter{conn: conn, timeout: s.writeTimeout()}
	w := proto.NewWriter(dw)

	full, ok := s.handshakeSessionPeer(conn, r, w)
	if !ok {
		return
	}
	if !full {
		defer s.releaseLimitedConn()
		s.serveLimited(conn, r, w)
		return
	}
	dw.enabled.Store(true)
	s.serveTrustedConn(sessionID, conn, r, dw, w)
}

func (s *Supervisor) serveTrustedConn(sessionID string, conn net.Conn, r *bufio.Reader, dw *boundedConnWriter, w *proto.Writer) {
	for {
		_ = conn.SetReadDeadline(time.Now().Add(s.idleTimeout()))
		f, err := proto.Read(r)
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Time{})
		switch f.Type {
		case proto.TPing:
			if err := w.Write(proto.TPong, f.Payload); err != nil {
				return
			}
		case proto.TRequest:
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				return
			}
			if isStreamRequest(req.Op) {
				if s.handleStreamRequest(sessionID, conn, r, w, req) {
					return
				}
				continue
			}
			if req.Op == api.OpExec {
				dw.disable()
			}
			if !s.handleRequest(sessionID, conn, r, w, req) {
				return
			}
		case proto.TAttach:
			dw.disable()
			s.handleAttach(sessionID, conn, r, w, f)
			return
		case proto.TUploadBegin:
			dw.disable()
			s.handleUpload(sessionID, conn, r, w, f.Payload)
			return
		case proto.TDetach:
			// Not attached on this connection; ignore harmlessly.
		default:
			s.refuseFrame("client", f.Type)
			return
		}
	}
}

func (s *Supervisor) serveLimited(conn net.Conn, r *bufio.Reader, w *proto.Writer) {
	refusal := host.ErrInside()
	if conn != nil {
		_ = conn.SetDeadline(time.Now().Add(s.helloTimeout()))
	}
	pings := 0
	for {
		f, err := proto.Read(r)
		if err != nil {
			return
		}
		switch f.Type {
		case proto.TPing:
			pings++
			if pings > maxLimitedPings {
				return
			}
			if err := w.Write(proto.TPong, f.Payload); err != nil {
				return
			}
		case proto.TRequest:
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				return
			}
			_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: refusal})
			return
		default:
			_ = w.WriteJSON(proto.TError, refusal)
			return
		}
	}
}

func (s *Supervisor) refuseLimitedOnce(conn net.Conn, r *bufio.Reader, w *proto.Writer, deadline time.Time) {
	refusal := host.ErrInside()
	if conn != nil {
		_ = conn.SetDeadline(deadline)
	}
	f, err := proto.Read(r)
	if err != nil {
		return
	}
	if f.Type == proto.TRequest {
		var req proto.Request
		if json.Unmarshal(f.Payload, &req) == nil {
			_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: refusal})
			return
		}
	}
	_ = w.WriteJSON(proto.TError, refusal)
}

func (s *Supervisor) refuseFrame(dir string, t proto.Type) {
	s.log.Warn("refused disallowed frame", "direction", dir, "type", fmt.Sprintf("0x%02x", byte(t)))
	s.audit.Record(AuditEntry{
		Event:   "frame_refused",
		Session: s.id,
		Detail:  fmt.Sprintf("%s frame 0x%02x", dir, byte(t)),
	})
}

func (s *Supervisor) handleRequest(sessionID string, conn net.Conn, r *bufio.Reader, w *proto.Writer, req proto.Request) bool {
	switch req.Op {
	case "info":
		s.handleInfo(sessionID, w, req)
	case api.OpRename:
		s.handleRename(sessionID, w, req)
	case "sockets":
		writeResponse(w, req.ID, host.SocketsState{PeerCheck: s.peerCheck, Version: version.Version}, nil)
	case "hook":
		writeResponse(w, req.ID, nil, host.ErrNoHooksHere())
		return false
	case "secrets":
		writeResponseError(w, req.ID, "forbidden", "the session has already started", "Pass secrets when starting or resuming a session.")
		return false
	case api.OpArm:
		s.handleArm(w, req)
	case api.OpStop:
		s.handleStopRequest(w, req)
	case "kill":
		return s.handleKill(sessionID, w, req)
	case api.OpSpawn:
		s.handleSpawn(w, req)
	case api.OpExec:
		s.handleExecConn(conn, r, w, req)
		return false
	case api.OpPortGrant:
		s.handlePortGrant(w, req)
	case api.OpPortRevoke:
		s.handlePortRevoke(w, req)
	case "usage":
		s.handleUsage(w, req)
	case "redact":
		s.handleRedact(w, req)
	case "policy.reload":
		s.handlePolicyReload(w, req)
	case api.OpPolicyLs:
		s.handlePolicyList(w, req)
	case api.OpPolicyCheck:
		s.handlePolicyCheck(w, req)
	case api.OpPolicyAdd:
		s.handlePolicyAdd(w, req)
	case api.OpPolicyRm:
		s.handlePolicyRemove(w, req)
	case api.OpPolicyRefuse:
		s.handlePolicyRefuse(w, req)
	case api.OpPolicyReplace:
		s.handlePolicyReplace(w, req)
	case api.OpHoldAnswer:
		s.handleHoldAnswer(w, req)
	case api.OpPulled:
		s.handlePulled(sessionID, w, req)
	case "fork.copy":
		s.handleForkCopy(w, req)
	case "refs":
		s.handleRefs(w, req)
	case api.OpImageSave:
		s.handleImageSave(w, req)
	case api.OpImageKeep:
		s.handleImageKeep(w, req)
	case api.OpImageDrop:
		s.handleImageDrop(w, req)
	case api.OpPeek, api.OpSend:
		s.forwardHolderRequest(sessionID, w, req)
	case api.OpPorts:
		s.handlePorts(sessionID, w, req)
	case api.OpDebugStart, api.OpDebugStop, api.OpDebugProfile, api.OpDebugSave:
		if !s.isWallNone() {
			writeResponseError(w, req.ID, "unknown_op", "unknown request "+req.Op, "Update the host helper.")
			return true
		}
		s.forwardDebugRequest(sessionID, w, req)
	default:
		writeResponseError(w, req.ID, "unknown_op", "unknown request "+req.Op, "Update the host helper.")
	}
	return true
}

func (s *Supervisor) handleInfo(sessionID string, w *proto.Writer, req proto.Request) {
	s.mu.Lock()
	sess := s.sessions[sessionID]
	if sess == nil || sess.starting || sess.m == nil {
		s.mu.Unlock()
		writeResponseError(w, req.ID, "not_found", "session not in sandbox", "List sessions with ls.")
		return
	}
	m := snapshotManifest(sess.m)
	s.mu.Unlock()
	writeResponse(w, req.ID, m, nil)
}

func (s *Supervisor) handleRename(sessionID string, w *proto.Writer, req proto.Request) {
	var args struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(req.Args, &args) != nil || strings.TrimSpace(args.Name) == "" {
		writeResponseError(w, req.ID, "bad_request", "a name is needed", "Pass a non-empty name.")
		return
	}
	name := strings.TrimSpace(args.Name)
	s.mu.Lock()
	sess := s.sessions[sessionID]
	if sess == nil || sess.starting || sess.m == nil {
		s.mu.Unlock()
		writeResponseError(w, req.ID, "not_found", "session not in sandbox", "List sessions with ls.")
		return
	}
	prevName := sess.m.Name
	sess.m.Name = name
	s.mu.Unlock()
	var saveErr error
	if sessionID == s.id {
		saveErr = s.save(false)
	} else {
		saveErr = s.saveChild(sessionID)
	}
	if saveErr != nil {
		s.mu.Lock()
		if cur := s.sessions[sessionID]; cur != nil && cur.m != nil && cur.m.Name == name {
			cur.m.Name = prevName
		}
		s.mu.Unlock()
		writeResponseError(w, req.ID, "save_failed", "could not save renamed session: "+saveErr.Error(), "Check disk space and permissions on the host.")
		return
	}
	s.audit.Record(AuditEntry{Event: "rename", Session: sessionID, Detail: api.CleanText(name, 100)})
	writeResponse(w, req.ID, api.RenameResult{Name: name}, nil)
}

func (s *Supervisor) handleKill(sessionID string, w *proto.Writer, req proto.Request) bool {
	if sessionID != s.id {
		if perr := s.killChildSession(sessionID); perr != nil {
			writeResponse(w, req.ID, nil, perr)
			return false
		}
		writeResponse(w, req.ID, map[string]bool{"killed": true}, nil)
		return false
	}
	writeResponse(w, req.ID, map[string]bool{"killed": true}, nil)
	go s.requestStop("killed by request", false)
	return true
}

func (s *Supervisor) openHolderStream(ctx context.Context, sessionID string) (*link.Stream, *bufio.Reader, *proto.Writer, error) {
	st, err := s.link.Open(ctx, link.KindHolder, guest.HolderHeader{Session: sessionID})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open holder stream: %w", err)
	}
	hw := proto.NewWriter(st)
	hr := bufio.NewReaderSize(st, 64<<10)
	_ = st.SetDeadline(time.Now().Add(5 * time.Second))
	if err := hw.WriteJSON(proto.THello, proto.Hello{
		Magic:    proto.Magic,
		Protocol: version.Protocol,
		Version:  version.Version,
		Role:     "bridge",
	}); err != nil {
		_ = st.Close()
		return nil, nil, nil, err
	}
	f, err := proto.Read(hr)
	if err != nil || f.Type != proto.THello {
		_ = st.Close()
		return nil, nil, nil, errors.New("guest holder did not answer hello")
	}
	_ = st.SetDeadline(time.Time{})
	return st, hr, hw, nil
}

func (s *Supervisor) forwardHolderRequest(sessionID string, w *proto.Writer, req proto.Request) {
	fail := func(code, msg, hint string) {
		writeResponseError(w, req.ID, code, msg, hint)
	}
	if req.Op == api.OpSend {
		var args struct {
			Text  string `json:"text"`
			Enter bool   `json:"enter"`
		}
		if json.Unmarshal(req.Args, &args) == nil {
			data := []byte(args.Text)
			if args.Enter {
				data = append(data, '\r')
			}
			s.noteTyping(data)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, hr, hw, err := s.openHolderStream(ctx, sessionID)
	if err != nil {
		fail("session_gone", "the session's guest holder did not answer", "Check the session status with ls.")
		return
	}
	defer st.Close()
	_ = st.SetDeadline(time.Now().Add(5 * time.Second))
	if err := hw.WriteJSON(proto.TRequest, req); err != nil {
		fail("session_gone", err.Error(), "Try again.")
		return
	}
	f, err := proto.Read(hr)
	if err != nil {
		fail("session_gone", "the guest holder closed before replying", "Try again.")
		return
	}
	if f.Type != proto.TResponse {
		s.refuseFrame("guest", f.Type)
		fail("protocol", "unexpected frame from guest holder", "Stop and resume the session.")
		return
	}
	if req.Op != api.OpPeek && len(f.Payload) > maxGuestControlFrame {
		s.refuseFrame("guest", f.Type)
		fail("protocol", "guest holder reply was too large", "Stop and resume the session.")
		return
	}
	var resp proto.Response
	if json.Unmarshal(f.Payload, &resp) != nil {
		fail("protocol", "invalid reply from guest holder", "Try again.")
		return
	}
	resp.ID = req.ID
	if !resp.OK {
		resp.Result = nil
		resp.Error = cleanGuestError(resp.Error, "holder", "the guest request failed", "Try again.")
		_ = w.WriteJSON(proto.TResponse, resp)
		return
	}
	switch req.Op {
	case api.OpPorts:
		var ports []api.Port
		if json.Unmarshal(resp.Result, &ports) != nil {
			fail("protocol", "invalid port list from guest holder", "Try again.")
			return
		}
		merged := s.mergePorts(cleanPorts(ports))
		resp.Result, _ = json.Marshal(merged)
		_ = w.WriteJSON(proto.TResponse, resp)
	case api.OpSend:
		var res api.SendResult
		if json.Unmarshal(resp.Result, &res) != nil {
			fail("protocol", "invalid send reply from guest holder", "Try again.")
			return
		}
		resp.Result, _ = json.Marshal(res)
		_ = w.WriteJSON(proto.TResponse, resp)
	default:
		_ = w.WriteJSON(proto.TResponse, resp)
	}
}
