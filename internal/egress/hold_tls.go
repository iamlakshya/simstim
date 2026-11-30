package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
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

// waitExplicitHold holds an explicit CONNECT or plain-HTTP flow under
// network.unknown="ask", emitting the hold/deny audit line on failure and
// returning the updated Decision on approval.
func (s *Server) waitExplicitHold(ctx context.Context, host string, port int, mode, method, redactedPath string) (Decision, string, bool) {
	res := s.Holds.Wait(ctx, host, port, false)
	switch res.Outcome {
	case HoldAllowed, HoldAllowedOnce:
		outMode := Mode(mode)
		if outMode != ModeHTTP {
			outMode = ModeSplice
			if ic, _ := s.Engine.ShouldIntercept(host, port); ic {
				outMode = ModeIntercept
			}
		}
		return Decision{Action: ActionAllow, Mode: outMode, Rule: res.Rule, snap: res.snap}, "", true
	case HoldTimedOut:
		body := HoldWaitHint(s.Engine.Session(), host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
			Status: http.StatusForbidden, Rule: "unknown:ask", Decision: "hold", Why: body,
		})
		return Decision{}, body, false
	case HoldClientGone:
		body := HoldWaitHint(s.Engine.Session(), host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
			Status: 0, Rule: "unknown:ask", Decision: "hold", Why: "client disconnected during hold",
		})
		return Decision{}, body, false
	default:
		body := s.Engine.DenyHint(host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
			Status: http.StatusForbidden, Rule: res.Rule, Decision: string(ActionDeny), Why: body,
		})
		return Decision{}, body, false
	}
}

// waitTransparentHold holds a transparent (microvm) flow for at most 3s under
// network.unknown="ask". On timeout or refusal, port 443 completes TLS with a
// leaf from the session's CA and answers HTTP requests with 403; any other port
// closes the link stream with code 2 (refused) (isolation spec 7.2).
func (s *Server) waitTransparentHold(ctx context.Context, clientConn net.Conn, host string, port int) (Decision, bool) {
	res := s.Holds.Wait(ctx, host, port, true)
	switch res.Outcome {
	case HoldAllowed, HoldAllowedOnce:
		mode := ModeSplice
		if ic, _ := s.Engine.ShouldIntercept(host, port); ic {
			mode = ModeIntercept
		}
		return Decision{Action: ActionAllow, Mode: mode, Rule: res.Rule, snap: res.snap}, true
	case HoldTimedOut:
		body := HoldWaitHint(s.Engine.Session(), host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice),
			Status: http.StatusForbidden, Rule: "unknown:ask", Decision: "hold", Why: body,
		})
		if port == 443 {
			s.serveTransparent403(ctx, clientConn, host, body)
		} else {
			closeStreamRefused(clientConn)
		}
		return Decision{}, false
	case HoldClientGone:
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice),
			Status: 0, Rule: "unknown:ask", Decision: "hold", Why: "client disconnected during hold",
		})
		return Decision{}, false
	default:
		body := s.Engine.DenyHint(host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice),
			Status: http.StatusForbidden, Rule: res.Rule, Decision: string(ActionDeny), Why: body,
		})
		if port == 443 {
			s.serveTransparent403(ctx, clientConn, host, body)
		} else {
			closeStreamRefused(clientConn)
		}
		return Decision{}, false
	}
}
