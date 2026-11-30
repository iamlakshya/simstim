package egress

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/elazarl/goproxy"
)

// ArmDecoysArgs is the payload of the live "decoys.arm" ctl request.
type ArmDecoysArgs struct {
	Decoys []DecoyTripwire `json:"decoys"`
}

func initServerDecoys(reg *DecoyRegistry, eng *Engine, redactor *Redactor) *DecoyRegistry {
	if reg == nil {
		reg = NewDecoyRegistry()
	}
	if dh := reg.Hosts(); len(dh) > 0 && eng != nil {
		eng.RegisterDecoyHosts(dh)
	}
	if redactor != nil {
		redactor.Merge(reg.RedactMap())
	}
	return reg
}

func (s *Server) isDecoyHost(host string) bool {
	return s.Decoys != nil && s.Decoys.MatchesHost(host)
}

func (s *Server) shouldInterceptDeniedDecoy(normHost string, port int) bool {
	return port != 22 && s.isDecoyHost(normHost) && !s.Engine.IsSpliceOnly(normHost)
}

func (s *Server) emitDecoyAudit(kind, host string, port int, mode, method, redactedPath string, status int, m DecoyMatch) string {
	cleanHost := host
	if s.Decoys != nil {
		cleanHost = s.Decoys.RedactHost(host)
	}
	why := fmt.Sprintf("decoy %s, sent to %s", m.Name, cleanHost)
	s.emitAudit(AuditEvent{
		Kind:     kind,
		Host:     cleanHost,
		Port:     port,
		Mode:     mode,
		Method:   method,
		Path:     redactedPath,
		Status:   status,
		Rule:     "decoy",
		Secret:   m.Name,
		Decision: string(ActionDeny),
		Why:      why,
	})
	return why
}

func (s *Server) checkDecoyHost(rawHost string, port int, mode, method string) (string, bool) {
	if s.Decoys == nil || !s.Decoys.HasAny() {
		return "", false
	}
	m, hit := s.Decoys.CheckDNS(rawHost)
	if !hit {
		return "", false
	}
	why := s.emitDecoyAudit("net", rawHost, port, mode, method, "", http.StatusForbidden, m)
	return "egress: " + why, true
}

func (s *Server) checkRequestDecoy(r *http.Request, host string, port int, mode, method, redactedPath string, inspectBody bool) (string, bool) {
	if s.Decoys == nil || !s.Decoys.HasAny() {
		return "", false
	}
	var bodyPrefix []byte
	if inspectBody && r != nil && r.Body != nil && r.Body != http.NoBody {
		var err error
		bodyPrefix, err = peekRequestBody(r, DecoyBodyInspectBytes)
		if err != nil {
			bodyPrefix = nil
		}
	}
	m, hit := s.Decoys.CheckRequest(r, bodyPrefix)
	if !hit {
		return "", false
	}
	drainSmallBody(r)
	why := s.emitDecoyAudit("net", host, port, mode, method, redactedPath, http.StatusForbidden, m)
	return "egress: " + why, true
}

func (g *Gateway) checkGatewayDecoy(w http.ResponseWriter, r *http.Request, route *gatewayRoute, redactedPath string, bodyBytes []byte) bool {
	if g.decoys == nil || !g.decoys.HasAny() {
		return false
	}
	if len(bodyBytes) > DecoyBodyInspectBytes {
		bodyBytes = bodyBytes[:DecoyBodyInspectBytes]
	}
	m, hit := g.decoys.CheckRequest(r, bodyBytes)
	if !hit {
		return false
	}
	why := fmt.Sprintf("decoy %s, sent to %s", m.Name, route.upstreamHost)
	g.emitAudit(AuditEvent{
		Kind: "net", Host: route.upstreamHost, Port: route.upstreamPort,
		Mode: string(ModeGateway), Method: r.Method, Path: redactedPath,
		Status: http.StatusForbidden, Rule: "decoy", Secret: m.Name,
		Decision: string(ActionDeny), Why: why,
	})
	writeProviderError(w, routeWire(route), http.StatusForbidden, providerForbiddenType(routeWire(route)), "egress: "+why)
	return true
}

func (s *Server) deniedDecoyConnectAction(normHost string, port int, dec Decision) *goproxy.ConnectAction {
	return &goproxy.ConnectAction{
		Action: goproxy.ConnectHijack,
		Hijack: func(req *http.Request, clientConn net.Conn, _ *goproxy.ProxyCtx) {
			s.hijackDeniedDecoyConnect(req.Context(), clientConn, normHost, port, dec)
		},
	}
}

// hijackDeniedDecoyConnect intercepts TLS on a CONNECT flow to a decoy host
// that policy refused (or held/classified), reads the request line, headers
// and first 1 MiB of body to detect decoy misuse, and only then applies the
// policy decision without ever dialing upstream for refused hosts (spec 21.7 rule 5).
func (s *Server) hijackDeniedDecoyConnect(ctx context.Context, clientConn net.Conn, host string, port int, dec Decision) {
	defer func() { _ = clientConn.Close() }()
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	ch, replay, err := PeekClientHello(ctx, clientConn, s.sniTimeout)
	if err == nil {
		if _, hit := s.checkDecoyHost(ch.ServerName, port, string(ModeIntercept), http.MethodConnect); hit {
			return
		}
		err = CheckClientHello(ch, host)
	}
	if err != nil {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeIntercept), Method: http.MethodConnect,
			Status: http.StatusForbidden, Rule: dec.Rule, Decision: string(ActionDeny), Why: dec.Why,
		})
		return
	}
	s.serveDeniedDecoyTLS(ctx, &replayConn{Conn: clientConn, buf: bytes.NewReader(replay)}, host, port, dec, http.MethodConnect, false)
}

// serveDeniedDecoyTransparent intercepts a transparent flow to a decoy host
// that policy refused, inspects the HTTP request for decoy values, and applies
// the policy decision without dialing upstream when refused (spec 21.7 rule 5).
func (s *Server) serveDeniedDecoyTransparent(ctx context.Context, clientConn net.Conn, host string, port int, dec Decision) {
	if port == 80 {
		s.serveDeniedDecoyHTTPConn(ctx, clientConn, "http", host, port, dec, "", true)
		return
	}
	ch, replay, err := PeekClientHello(ctx, clientConn, s.sniTimeout)
	if err == nil {
		if _, hit := s.checkDecoyHost(ch.ServerName, port, string(ModeIntercept), ""); hit {
			return
		}
		err = CheckClientHello(ch, host)
	}
	if err != nil {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeIntercept),
			Status: http.StatusForbidden, Rule: dec.Rule, Decision: string(ActionDeny), Why: dec.Why,
		})
		return
	}
	s.serveDeniedDecoyTLS(ctx, &replayConn{Conn: clientConn, buf: bytes.NewReader(replay)}, host, port, dec, "", true)
}

func (s *Server) serveDeniedDecoyTLS(ctx context.Context, rawConn net.Conn, host string, port int, policyDec Decision, fallbackMethod string, transparent bool) {
	tlsCfg := s.CA.TLSConfigForHost(host, true)
	tlsConn := tls.Server(&tlsCloseConn{
		Conn:     rawConn,
		canceled: func() bool { return ctx.Err() != nil },
	}, tlsCfg)
	defer func() { _ = tlsConn.Close() }()

	hsCtx, cancel := context.WithTimeout(ctx, s.sniTimeout)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeIntercept), Method: fallbackMethod,
			Status: http.StatusForbidden, Rule: policyDec.Rule, Decision: string(ActionDeny), Why: policyDec.Why,
		})
		return
	}
	s.serveDeniedDecoyHTTPConn(ctx, tlsConn, "https", host, port, policyDec, fallbackMethod, transparent)
}

func (s *Server) serveDeniedDecoyHTTPConn(ctx context.Context, conn net.Conn, scheme, host string, port int, policyDec Decision, fallbackMethod string, transparent bool) {
	var handled atomic.Bool
	var handlers interceptHandlerGate
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !handlers.enter() {
			return
		}
		defer handlers.leave()
		handled.Store(true)
		s.serveDeniedDecoyHTTP(w, r, scheme, host, port, policyDec, transparent, conn)
	})

	var serveConn net.Conn
	var protos http.Protocols
	if tc, ok := conn.(*tls.Conn); ok && tc.ConnectionState().NegotiatedProtocol == "h2" {
		protos.SetHTTP2(true)
		serveConn = conn
	} else {
		protos.SetHTTP1(true)
		serveConn = newValidatingHTTP1Conn(conn, func(rejectErr error) {
			handled.Store(true)
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: string(ModeIntercept),
				Status: http.StatusBadRequest, Rule: "smuggle", Decision: string(ActionDeny), Why: rejectErr.Error(),
			})
		})
	}

	connCtx, connCancel := context.WithCancel(ctx)
	defer connCancel()
	lis := newSingleConnListener(serveConn)
	httpSrv := &http.Server{
		Handler:           handler,
		Protocols:         &protos,
		IdleTimeout:       15 * time.Second,
		ReadHeaderTimeout: 15 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return connCtx },
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed || st == http.StateHijacked {
				_ = lis.Close()
			}
		},
	}
	stop := context.AfterFunc(connCtx, func() {
		_ = httpSrv.Close()
		_ = conn.Close()
	})
	defer stop()
	_ = httpSrv.Serve(lis)
	handlers.closeAndWait()

	if !handled.Load() {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeIntercept), Method: fallbackMethod,
			Status: http.StatusForbidden, Rule: policyDec.Rule, Decision: string(ActionDeny), Why: policyDec.Why,
		})
	}
}

func (s *Server) serveDeniedDecoyHTTP(w http.ResponseWriter, r *http.Request, scheme, host string, port int, policyDec Decision, transparent bool, conn io.Closer) {
	allowSlash := !s.Engine.HasPathRule(host, port)
	canon, cerr := CanonicalizeRequest(r, host, port, scheme, allowSlash)
	redactedPath := s.Redactor.Path(r.URL.Path)
	method := r.Method
	if cerr == nil {
		redactedPath = s.Redactor.Path(canon.Path)
		method = canon.Method
	}
	if why, hit := s.checkRequestDecoy(r, host, port, string(ModeIntercept), method, redactedPath, true); hit {
		http.Error(w, why, http.StatusForbidden)
		return
	}
	if cerr != nil {
		status, rule := http.StatusBadRequest, "smuggle"
		if errors.Is(cerr, ErrQueryTooLong) {
			status, rule = http.StatusRequestURITooLong, "query_too_long"
		} else if errors.Is(cerr, ErrHostMismatch) {
			rule = "host_mismatch"
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeIntercept),
			Method: r.Method, Path: redactedPath,
			Status: status, Rule: rule, Decision: string(ActionDeny), Why: cerr.Error(),
		})
		http.Error(w, cerr.Error(), status)
		return
	}

	// No decoy matched: now apply the policy's decision (deferred classify/ask
	// when applicable, otherwise immediate deny without dialing upstream).
	if policyDec.Rule == "unknown:classify" {
		dec, body, ok := s.classifyExplicit(r.Context(), host, port, string(ModeIntercept), canon.Method, redactedPath)
		if !ok {
			drainSmallBody(r)
			http.Error(w, body, http.StatusForbidden)
			return
		}
		s.forwardDeferredDecoyRequest(w, r, scheme, host, port, dec, conn)
		return
	}
	if policyDec.Rule == "unknown:ask" && s.Holds != nil {
		dec, body, ok := s.waitHoldForDecoyHTTP(r.Context(), host, port, canon.Method, redactedPath, transparent)
		if !ok {
			drainSmallBody(r)
			http.Error(w, body, http.StatusForbidden)
			return
		}
		s.forwardDeferredDecoyRequest(w, r, scheme, host, port, dec, conn)
		return
	}

	drainSmallBody(r)
	body := policyDec.Why
	if body == "" {
		body = s.denyBody(host, port, policyDec)
	}
	s.emitAudit(AuditEvent{
		Kind: "net", Host: host, Port: port, Mode: string(ModeIntercept),
		Method: canon.Method, Path: redactedPath,
		Status: http.StatusForbidden, Rule: policyDec.Rule, Decision: string(ActionDeny), Why: policyDec.Why,
	})
	http.Error(w, body, http.StatusForbidden)
}

func (s *Server) waitHoldForDecoyHTTP(ctx context.Context, host string, port int, method, redactedPath string, transparent bool) (Decision, string, bool) {
	if !transparent {
		return s.waitExplicitHold(ctx, host, port, string(ModeIntercept), method, redactedPath)
	}
	res := s.Holds.Wait(ctx, host, port, true)
	switch res.Outcome {
	case HoldAllowed, HoldAllowedOnce:
		return Decision{Action: ActionAllow, Mode: ModeIntercept, Rule: res.Rule, snap: res.snap}, "", true
	case HoldTimedOut, HoldClientGone:
		body := HoldWaitHint(s.Engine.Session(), host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeIntercept), Method: method, Path: redactedPath,
			Status: http.StatusForbidden, Rule: "unknown:ask", Decision: "hold", Why: body,
		})
		return Decision{}, body, false
	default:
		body := s.Engine.DenyHint(host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeIntercept), Method: method, Path: redactedPath,
			Status: http.StatusForbidden, Rule: res.Rule, Decision: string(ActionDeny), Why: body,
		})
		return Decision{}, body, false
	}
}

func (s *Server) forwardDeferredDecoyRequest(w http.ResponseWriter, r *http.Request, scheme, host string, port int, allowedDec Decision, conn io.Closer) {
	if cl := s.classifier(); cl != nil {
		cl.MarkReached(host)
	}
	allowedDec.Mode = ModeIntercept
	target := interceptTarget{
		host:       host,
		port:       port,
		scheme:     scheme,
		allowSlash: !s.Engine.HasPathRule(host, port),
		tunnelDec:  allowedDec,
	}
	s.serveInterceptedRequest(w, r, target, nil, conn)
}

func normalizeDecoyHostPattern(raw string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
}

func matchDecoyHostAny(patterns []string, host string) bool {
	for _, pat := range patterns {
		if matchDecoyHostPattern(pat, host) {
			return true
		}
	}
	return false
}

// matchDecoyHostPattern matches exact hosts (sts.amazonaws.com, github.com),
// leading suffix wildcards (*.amazonaws.com) and single-label wildcards in any
// label position (sts.*.amazonaws.com).
func matchDecoyHostPattern(pattern, host string) bool {
	pat := normalizeDecoyHostPattern(pattern)
	h := normalizeDecoyHostPattern(host)
	if pat == "" || h == "" {
		return false
	}
	if pat == h {
		return true
	}
	if strings.HasPrefix(pat, "*.") && !strings.Contains(pat[2:], "*") {
		suffix := pat[1:]
		return len(h) > len(suffix) && strings.HasSuffix(h, suffix)
	}
	pLabels := strings.Split(pat, ".")
	hLabels := strings.Split(h, ".")
	if len(pLabels) != len(hLabels) {
		return false
	}
	for i := range pLabels {
		if pLabels[i] == "*" {
			if hLabels[i] == "" {
				return false
			}
			continue
		}
		if pLabels[i] != hLabels[i] {
			return false
		}
	}
	return true
}

func stripASCIIWhitespace(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == '\r' || c == '\n' || c == ' ' || c == '\t' {
			continue
		}
		out = append(out, c)
	}
	return out
}

type prefixReadCloser struct {
	prefix []byte
	r      io.Reader
	c      io.Closer
}

func (p *prefixReadCloser) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if err != nil && err != io.EOF {
		return n, fmt.Errorf("egress: read request body: %w", err)
	}
	return n, err //nolint:wrapcheck // io.EOF must pass through unwrapped for io.Copy
}

func (p *prefixReadCloser) Close() error {
	if p.c == nil {
		return nil
	}
	if err := p.c.Close(); err != nil {
		return fmt.Errorf("egress: close request body: %w", err)
	}
	return nil
}

// peekRequestBody reads up to limit bytes from r.Body without losing any bytes
// for downstream forwarding.
func peekRequestBody(r *http.Request, limit int64) ([]byte, error) {
	if r == nil || r.Body == nil || r.Body == http.NoBody || limit <= 0 {
		return nil, nil
	}
	if p, ok := r.Body.(*prefixReadCloser); ok {
		return p.prefix, nil
	}
	orig := r.Body
	buf, err := io.ReadAll(io.LimitReader(orig, limit))
	if err != nil {
		return nil, fmt.Errorf("egress: inspect request body: %w", err)
	}
	r.Body = &prefixReadCloser{
		prefix: buf,
		r:      io.MultiReader(bytes.NewReader(buf), orig),
		c:      orig,
	}
	return buf, nil
}
