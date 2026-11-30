package egress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

type noopLogger struct{}

func (noopLogger) Printf(string, ...any) {}

func (s *Server) emitAudit(ev AuditEvent) {
	if s.audit == nil {
		return
	}
	ev.V = 1
	if ev.T.IsZero() {
		ev.T = time.Now().UTC()
	}
	s.audit(ev)
}

func (s *Server) denyBody(host string, port int, dec Decision) string {
	if dec.Why != "" && (dec.Rule == "range" || (len(dec.Rule) >= len("gateway:") && dec.Rule[:len("gateway:")] == "gateway:")) {
		return dec.Why
	}
	return s.Engine.DenyHint(host, port)
}

func auditDecision(d Decision) string {
	if d.Action != ActionAllow {
		return string(ActionDeny)
	}
	if d.Rule == "unknown:allow" {
		return "allow-unknown"
	}
	return string(ActionAllow)
}

// HandleTransparent handles a transparent TCP flow (for example from a microvm
// guest) whose destination host (or synthetic DNS IP) and port come from the
// stream header. It enforces policy, address checks, and port-443 SNI/ECH
// checks.
func (s *Server) HandleTransparent(ctx context.Context, clientConn net.Conn, rawHost string, port int) {
	defer func() { _ = clientConn.Close() }()

	host := rawHost
	if addr, err := netip.ParseAddr(rawHost); err == nil {
		if mapped, ok := s.DNS.LookupSynthetic(addr); ok {
			host = mapped
		}
	}
	normHost, err := normalizeHost(host)
	if err != nil || port < 1 || port > 65535 {
		if _, hit := s.checkDecoyHost(host, port, string(ModeSplice), ""); hit {
			return
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: rawHost, Port: port, Mode: string(ModeSplice),
			Status: http.StatusBadRequest, Rule: "invalid", Decision: string(ActionDeny),
			Why: "invalid transparent stream header",
		})
		return
	}
	if _, hit := s.checkDecoyHost(normHost, port, string(ModeSplice), ""); hit {
		return
	}

	dec, ok := s.resolveTransparentDecision(ctx, clientConn, normHost, port)
	if !ok {
		return
	}
	if cl := s.classifier(); cl != nil {
		cl.MarkReached(normHost)
	}

	if dec.Mode != ModeIntercept {
		if used, limit, ok := s.checkUploadBudget(normHost); !ok {
			s.auditUploadBudget(normHost, port, string(ModeSplice), "", "", 0, 0, used, limit)
			return
		}
	}

	addrs, err := s.Dialer.ResolveAndCheck(ctx, normHost, port)
	if err != nil {
		status, decision := errHTTPStatus(err)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: normHost, Port: port, Mode: string(ModeSplice),
			Status: status, Rule: "range", Decision: decision, Why: err.Error(),
		})
		return
	}

	var replay []byte
	if port == 443 || dec.Mode == ModeIntercept {
		b, ok := s.peekTransparentClientHello(ctx, clientConn, normHost, port, dec)
		if !ok {
			return
		}
		replay = b
		if dec.Mode == ModeIntercept {
			s.serveInterceptTransparent(ctx, clientConn, replay, normHost, port, dec, addrs)
			return
		}
	}

	upstream, dialedAddr, err := s.Dialer.DialChecked(ctx, addrs, port)
	if err != nil {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: normHost, Port: port, Mode: string(ModeSplice),
			Status: http.StatusBadGateway, Rule: dec.Rule, Decision: "error", Why: err.Error(),
		})
		return
	}
	defer func() { _ = upstream.Close() }()
	if len(replay) > 0 {
		if _, exceeded, used, limit := s.UploadBudget.Consume(normHost, int64(len(replay))); exceeded {
			s.auditUploadBudget(normHost, port, string(ModeSplice), "", "", 0, 0, used, limit)
			return
		}
	}
	flowCtx, flowCancel := context.WithCancel(ctx)
	defer flowCancel()
	unregister, allowed := s.registerFlow(&activeFlow{
		kind:        flowSplice,
		host:        normHost,
		port:        port,
		addrs:       []netip.Addr{dialedAddr},
		oneShot:     isOneShotDecision(dec),
		decidedSnap: dec.snap,
		cancel:      flowCancel,
		closers:     []io.Closer{clientConn, upstream},
	})
	if !allowed {
		return
	}
	defer unregister()
	if len(replay) > 0 {
		if _, err := upstream.Write(replay); err != nil {
			s.emitAudit(AuditEvent{
				Kind: "net", Host: normHost, Port: port, Mode: string(ModeSplice),
				Status: http.StatusBadGateway, Rule: dec.Rule, Decision: "error", Why: err.Error(),
			})
			return
		}
	}
	up, down, budgetHit := spliceConnsWithBudget(flowCtx, clientConn, upstream, normHost, s.UploadBudget)
	totalUp := int64(len(replay)) + up
	if budgetHit {
		_, used, limit, _ := s.UploadBudget.Remaining(normHost)
		s.auditUploadBudget(normHost, port, string(ModeSplice), "", "", totalUp, down, used, limit)
		return
	}
	s.emitAudit(AuditEvent{
		Kind: "net", Host: normHost, Port: port, Mode: string(ModeSplice),
		Status: http.StatusOK, Up: totalUp, Down: down,
		Rule: dec.Rule, Decision: auditDecision(dec),
	})
}

func (s *Server) peekTransparentClientHello(ctx context.Context, clientConn net.Conn, normHost string, port int, dec Decision) ([]byte, bool) {
	ch, b, peekErr := PeekClientHello(ctx, clientConn, s.sniTimeout)
	if peekErr == nil {
		if _, hit := s.checkDecoyHost(ch.ServerName, port, string(dec.Mode), ""); hit {
			return nil, false
		}
		peekErr = CheckClientHello(ch, normHost)
	}
	if peekErr != nil {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: normHost, Port: port, Mode: string(dec.Mode),
			Status: http.StatusForbidden, Rule: "sni", Decision: string(ActionDeny), Why: peekErr.Error(),
		})
		return nil, false
	}
	return b, true
}

func (s *Server) resolveTransparentDecision(ctx context.Context, clientConn net.Conn, normHost string, port int) (Decision, bool) {
	dec := s.Engine.DecideForFlow(Request{Host: normHost, Port: port})
	if dec.Action != ActionAllow && s.shouldInterceptDeniedDecoy(normHost, port) {
		s.serveDeniedDecoyTransparent(ctx, clientConn, normHost, port, dec)
		return Decision{}, false
	}
	if dec.Action != ActionAllow && dec.Rule == "unknown:classify" {
		return s.classifyTransparent(ctx, clientConn, normHost, port)
	}
	if dec.Action != ActionAllow && dec.Rule == "unknown:ask" && s.Holds != nil {
		return s.waitTransparentHold(ctx, clientConn, normHost, port)
	}
	if dec.Action != ActionAllow {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: normHost, Port: port, Mode: string(ModeSplice),
			Status: http.StatusForbidden, Rule: dec.Rule, Decision: string(ActionDeny), Why: dec.Why,
		})
		return Decision{}, false
	}
	return dec, true
}

type auditReadCloser struct {
	io.ReadCloser
	down   int64
	once   sync.Once
	onDone func(int64)
}

func (a *auditReadCloser) Read(p []byte) (int, error) {
	n, err := a.ReadCloser.Read(p)
	a.down += int64(n)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, fmt.Errorf("egress: read upstream body: %w", err)
	}
	return n, err //nolint:wrapcheck // io.EOF must be returned directly for io.Copy
}

func (a *auditReadCloser) Close() error {
	err := a.ReadCloser.Close()
	a.once.Do(func() { a.onDone(a.down) })
	if err != nil {
		return fmt.Errorf("egress: close upstream body: %w", err)
	}
	return nil
}

func parseConnectAuthority(authority string) (string, int, error) {
	h, p, err := net.SplitHostPort(authority)
	if err != nil {
		return "", 0, fmt.Errorf("egress: CONNECT target %q must be host:port. Try: pass host:port", authority)
	}
	port, err := parsePort(p)
	if err != nil {
		return "", 0, err
	}
	norm, err := normalizeHost(h)
	if err != nil {
		return "", 0, err
	}
	return norm, port, nil
}

func parseURLHostPort(hostport, scheme string) (string, int, error) {
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		port, err := parsePort(p)
		if err != nil {
			return "", 0, err
		}
		norm, err := normalizeHost(h)
		return norm, port, err
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	norm, err := normalizeHost(hostport)
	return norm, port, err
}

func errHTTPStatus(err error) (int, string) {
	var refused *RefusedAddrError
	if errors.As(err, &refused) {
		return http.StatusForbidden, string(ActionDeny)
	}
	return http.StatusBadGateway, "error"
}

func textResponse(req *http.Request, status int, body string) *http.Response {
	protoMajor, protoMinor := 1, 1
	if req != nil && req.ProtoMajor > 0 {
		protoMajor, protoMinor = req.ProtoMajor, req.ProtoMinor
	}
	return &http.Response{
		StatusCode:    status,
		Status:        strconv.Itoa(status) + " " + http.StatusText(status),
		Proto:         fmt.Sprintf("HTTP/%d.%d", protoMajor, protoMinor),
		ProtoMajor:    protoMajor,
		ProtoMinor:    protoMinor,
		Header:        http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}},
		Body:          io.NopCloser(bytes.NewBufferString(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}
