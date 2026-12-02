package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

type refusedCloser interface {
	CloseRefused() error
}

func closeStreamRefused(c net.Conn) {
	if rc, ok := c.(refusedCloser); ok {
		_ = rc.CloseRefused()
		return
	}
	_ = c.Close()
}

// serveTransparent403 completes TLS on port 443 with a leaf from the session's
// in-memory CA and answers the HTTP/1.x request on the connection with a 403
// single-line hold or refusal body (isolation spec 7.2).
func (s *Server) serveTransparent403(ctx context.Context, clientConn net.Conn, host, body string) {
	if s.CA == nil {
		closeStreamRefused(clientConn)
		return
	}
	tlsCfg := s.CA.TLSConfigForHost(host, false)
	tlsConn := tls.Server(&tlsCloseConn{
		Conn:     clientConn,
		canceled: func() bool { return ctx.Err() != nil },
	}, tlsCfg)
	defer func() { _ = tlsConn.Close() }()

	hsCtx, cancel := context.WithTimeout(ctx, s.sniTimeout)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		return
	}

	br := bufio.NewReaderSize(tlsConn, 16<<10)
	_ = tlsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	head, err := readRawHTTP1Head(br, MaxHTTP1HeadBytes)
	if err != nil {
		return
	}
	framing, err := ValidateRawHTTP1Head(head)
	if err != nil {
		return
	}
	var reqReader io.Reader = bytes.NewReader(head)
	if framing.contentLength > 0 || framing.chunked {
		reqReader = io.MultiReader(reqReader, io.LimitReader(br, 64<<10))
	}
	req, err := http.ReadRequest(bufio.NewReader(reqReader))
	if err != nil {
		return
	}
	if req.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(req.Body, 64<<10))
		_ = req.Body.Close()
	}
	resp := textResponse(req, http.StatusForbidden, body+"\n")
	resp.Close = true
	_ = tlsConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = resp.Write(tlsConn)
	_ = resp.Body.Close()
}

// auditHoldOutcome emits the hold or deny audit event for a non-approved hold
// wait result and returns the refusal body and whether the caller should send
// a refusal response (false when the client already disconnected).
func (s *Server) auditHoldOutcome(res HoldResult, host string, port int, mode, method, redactedPath string) (body string, respond bool) {
	switch res.Outcome {
	case HoldTimedOut:
		body = HoldWaitHint(s.Engine.Session(), host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
			Status: http.StatusForbidden, Rule: "unknown:ask", Decision: "hold", Why: body,
		})
		return body, true
	case HoldClientGone:
		body = HoldWaitHint(s.Engine.Session(), host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
			Status: 0, Rule: "unknown:ask", Decision: "hold", Why: "client disconnected during hold",
		})
		return body, false
	default:
		body = s.Engine.DenyHint(host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
			Status: http.StatusForbidden, Rule: res.Rule, Decision: string(ActionDeny), Why: body,
		})
		return body, true
	}
}

func (s *Server) resolveHeldMode(host string, port int, reqMode Mode, rule string) (Mode, bool) {
	if reqMode == ModeHTTP {
		return ModeHTTP, true
	}
	if strings.HasPrefix(rule, "once:scope:") {
		if s.Engine.IsSpliceOnly(host) {
			return "", false
		}
		return ModeIntercept, true
	}
	if ic, _ := s.Engine.ShouldIntercept(host, port); ic {
		return ModeIntercept, true
	}
	return ModeSplice, true
}

func isScopedHoldRule(rule string) bool {
	if strings.HasPrefix(rule, "once:scope:") {
		return true
	}
	return (strings.HasPrefix(rule, "allow:") || strings.HasPrefix(rule, "grant:")) &&
		(strings.Contains(rule, "/") || strings.Contains(rule, " "))
}

// waitExplicitHold holds an explicit CONNECT or plain-HTTP flow under
// network.unknown="ask", emitting the hold/deny audit line on failure and
// returning the updated Decision on approval.
func (s *Server) waitExplicitHold(ctx context.Context, host string, port int, mode, method, redactedPath string) (Decision, string, bool) {
	res := s.Holds.Wait(ctx, host, port, false)
	if res.Outcome == HoldAllowed || res.Outcome == HoldAllowedOnce {
		outMode, ok := s.resolveHeldMode(host, port, Mode(mode), res.Rule)
		if !ok {
			body := s.Engine.DenyHint(host, port)
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
				Status: http.StatusForbidden, Rule: "method_path", Decision: string(ActionDeny), Why: body,
			})
			return Decision{}, body, false
		}
		return Decision{Action: ActionAllow, Mode: outMode, Rule: res.Rule, snap: res.snap}, "", true
	}
	body, _ := s.auditHoldOutcome(res, host, port, mode, method, redactedPath)
	return Decision{}, body, false
}

// waitTransparentHold holds a transparent (microvm) flow for at most 3s under
// network.unknown="ask". On timeout or refusal, port 443 completes TLS with a
// leaf from the session's CA and answers HTTP requests with 403; any other port
// closes the link stream with code 2 (refused) (isolation spec 7.2).
func (s *Server) waitTransparentHold(ctx context.Context, clientConn net.Conn, host string, port int) (Decision, bool) {
	return s.waitTransparentHoldWithCap(ctx, clientConn, host, port, 0)
}

func (s *Server) waitTransparentHoldWithCap(ctx context.Context, clientConn net.Conn, host string, port int, maxWait time.Duration) (Decision, bool) {
	res := s.Holds.WaitWithCap(ctx, host, port, true, maxWait)
	if res.Outcome == HoldAllowed || res.Outcome == HoldAllowedOnce {
		mode, ok := s.resolveHeldMode(host, port, ModeSplice, res.Rule)
		if !ok {
			body := s.Engine.DenyHint(host, port)
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: string(ModeSplice),
				Status: http.StatusForbidden, Rule: "method_path", Decision: string(ActionDeny), Why: body,
			})
			s.refuseTransparent(ctx, clientConn, host, port, body)
			return Decision{}, false
		}
		return Decision{Action: ActionAllow, Mode: mode, Rule: res.Rule, snap: res.snap}, true
	}
	body, respond := s.auditHoldOutcome(res, host, port, string(ModeSplice), "", "")
	if respond {
		s.refuseTransparent(ctx, clientConn, host, port, body)
	}
	return Decision{}, false
}
