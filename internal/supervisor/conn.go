package supervisor

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

const (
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

func (s *Supervisor) listen() error {
	sock := paths.Socket(s.id)
	for _, dir := range []string{filepath.Dir(filepath.Dir(sock)), filepath.Dir(sock)} {
		if err := paths.EnsurePrivateDir(dir); err != nil {
			return err
		}
	}
	ln, err := host.ListenPrivate(sock, "the session's socket")
	if err != nil {
		return err
	}
	s.ln = ln
	s.peerCheck = host.InOwnUnit(s.id)
	s.log.Info("session socket open", "peer_check", s.peerCheck)
	return nil
}

func (s *Supervisor) closeSocket() {
	s.closeSockOnce.Do(func() {
		if s.ln != nil {
			_ = s.ln.Close()
		}
		_ = os.Remove(paths.Socket(s.id))
		host.RemoveResourceStats(s.id)
	})
}

// closeListenerKeepFile closes ln without unlinking the underlying Unix
// socket file on disk. Go's net.UnixListener unlinks on Close by default.
func closeListenerKeepFile(ln net.Listener) {
	if ln == nil {
		return
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = ln.Close()
}

// closeSocketKeepFile closes the listener without removing paths.Socket(s.id)
// when sandbox termination was not confirmed, preventing callers from treating
// the session as cleanly stopped.
func (s *Supervisor) closeSocketKeepFile() {
	s.closeSockOnce.Do(func() {
		closeListenerKeepFile(s.ln)
	})
}

func (s *Supervisor) acceptLoop() {
	defer close(s.acceptDone)
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		if !s.trackConn(conn) {
			continue
		}
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.untrackConn(c)
			s.serveConn(c)
		}(conn)
	}
}

func (s *Supervisor) trackConn(c net.Conn) bool {
	s.connMu.Lock()
	if s.conns == nil || len(s.conns) >= s.maxConns() {
		s.connMu.Unlock()
		_ = c.Close()
		return false
	}
	s.conns[c] = struct{}{}
	// Add to wg under connMu so every Add strictly happens-before
	// closeAllConns() (which sets conns=nil under connMu) and s.wg.Wait().
	s.wg.Add(1)
	s.connMu.Unlock()
	return true
}

func (s *Supervisor) untrackConn(c net.Conn) {
	s.connMu.Lock()
	delete(s.conns, c)
	s.connMu.Unlock()
}

func (s *Supervisor) closeAllConns() {
	s.connMu.Lock()
	conns := s.conns
	s.conns = nil
	s.connMu.Unlock()
	for c := range conns {
		_ = c.Close()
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
