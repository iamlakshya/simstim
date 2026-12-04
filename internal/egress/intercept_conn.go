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
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type interceptStateKey struct{}

type interceptReqState struct {
	host            string
	port            int
	canon           CanonRequest
	redactedPath    string
	decRule         string
	decAudit        string
	secretName      string
	boundHost       bool
	skipUploadLimit bool
	upReader        *uploadBudgetReader
	reqBytes        int64
	audited         atomic.Bool
	evicted         atomic.Bool
	hijacked        atomic.Bool
	flow            *activeFlow
}

func (st *interceptReqState) uploadedBytes() int64 {
	if st.upReader != nil {
		if uploaded, _, _, _ := st.upReader.snapshot(); uploaded > 0 {
			return uploaded
		}
	}
	return st.reqBytes
}

func (s *Server) rewriteInterceptRequest(pr *httputil.ProxyRequest) {
	state, ok := pr.In.Context().Value(interceptStateKey{}).(*interceptReqState)
	if !ok {
		return
	}
	out := pr.Out
	out.Method = state.canon.Method
	// Copy exact canonical URL fields directly so canonical Path, WireRawPath
	// and RawQuery go upstream unchanged.
	u := *state.canon.URL
	out.URL = &u
	out.Host = u.Host
	out.RequestURI = ""
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	if state.boundHost {
		// Ask upstream for uncompressed responses so response scanning never
		// needs to fight compression; modifyInterceptResponse still decodes
		// gzip/deflate if upstream ignores Accept-Encoding (spec 7.2).
		out.Header.Set("Accept-Encoding", "identity")
	}
}

type interceptTarget struct {
	host       string
	port       int
	scheme     string
	tunnelDec  Decision
	reqDecided bool
}

func (t interceptTarget) upstreamScheme() string {
	if t.scheme != "" {
		return t.scheme
	}
	return "https"
}

type interceptConnConfig struct {
	host        string
	port        int
	idleTimeout time.Duration
	onReject    func(error)
	beforeServe func(connCtx context.Context, connCancel context.CancelFunc) (func(), bool)
	handle      func(w http.ResponseWriter, r *http.Request, connCancel context.CancelFunc)
}

func (s *Server) handshakeInterceptTLS(ctx context.Context, rawConn net.Conn, host string) (*tls.Conn, error) {
	tlsCfg := s.CA.TLSConfigForHost(host, true)
	tlsConn := tls.Server(&tlsCloseConn{
		Conn:     rawConn,
		canceled: func() bool { return ctx.Err() != nil },
	}, tlsCfg)
	hsCtx, cancel := context.WithTimeout(ctx, s.sniTimeout)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("egress: TLS handshake: %w", err)
	}
	return tlsConn, nil
}

func (s *Server) serveInterceptHTTPConn(ctx context.Context, conn net.Conn, cfg interceptConnConfig) {
	var handlers interceptHandlerGate
	var serveConn net.Conn
	var vconn *validatingHTTP1Conn
	var protos http.Protocols
	if tc, ok := conn.(*tls.Conn); ok && tc.ConnectionState().NegotiatedProtocol == "h2" {
		protos.SetHTTP2(true)
		serveConn = conn
	} else {
		protos.SetHTTP1(true)
		vconn = newValidatingHTTP1ServerConn(conn, func(rejectErr error) {
			if cfg.onReject != nil {
				cfg.onReject(rejectErr)
			}
			s.emitAudit(AuditEvent{
				Kind: "net", Host: cfg.host, Port: cfg.port, Mode: string(ModeIntercept),
				Status: http.StatusBadRequest, Rule: "smuggle", Decision: string(ActionDeny),
				Why: rejectErr.Error(),
			})
		})
		serveConn = vconn
	}

	connCtx, connCancel := context.WithCancel(ctx)
	defer connCancel()
	if cfg.beforeServe != nil {
		cleanup, ok := cfg.beforeServe(connCtx, connCancel)
		if !ok {
			return
		}
		if cleanup != nil {
			defer cleanup()
		}
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !handlers.enter() {
			return
		}
		defer handlers.leave()
		if rejectErr := vconn.matchReject(r); rejectErr != nil {
			w.Header().Set("Connection", "close")
			http.Error(w, rejectErr.Error(), http.StatusBadRequest)
			return
		}
		r, finishBody := s.attachInterceptBodyControl(w, r, connCancel)
		defer finishBody()
		cfg.handle(w, r, connCancel)
	})

	lis := newSingleConnListener(serveConn)
	httpSrv := &http.Server{
		Handler:           handler,
		Protocols:         &protos,
		IdleTimeout:       cfg.idleTimeout,
		ReadHeaderTimeout: 15 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return connCtx },
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateHijacked && vconn != nil {
				vconn.enablePassthrough()
			}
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
}

func (s *Server) rejectInterceptPolicyChange(w http.ResponseWriter, r *http.Request, host string, port int, method, redactedPath string) {
	drainSmallBody(r)
	body := s.Engine.DenyHint(host, port)
	s.emitAudit(AuditEvent{
		Kind: "net", Host: host, Port: port, Mode: string(ModeIntercept),
		Method: method, Path: redactedPath,
		Status: http.StatusForbidden, Rule: "policy_changed",
		Decision: string(ActionDeny), Why: "denied by policy update",
	})
	http.Error(w, body, http.StatusForbidden)
}

func (s *Server) wrapInterceptUpgradeResponse(resp *http.Response, state *interceptReqState, emit func(upDelta, down int64)) {
	rw, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		state.flow.addCloser(resp.Body)
		emit(0, 0)
		return
	}
	var budget *UploadBudget
	if !state.skipUploadLimit {
		budget = s.UploadBudget
	}
	auditRW := &auditReadWriteCloser{
		ReadWriteCloser: rw,
		budget:          budget,
		host:            state.host,
		onDone: func(up, down, used, limit int64, budgetHit bool) {
			if budgetHit {
				if !state.audited.Swap(true) {
					s.auditUploadBudget(state.host, state.port, string(ModeIntercept), state.canon.Method, state.redactedPath, state.uploadedBytes()+up, down, used, limit)
				}
				return
			}
			emit(up, down)
		},
	}
	state.flow.addCloser(auditRW)
	resp.Body = auditRW
}

func (s *Server) scanInterceptBoundResponse(resp *http.Response, state *interceptReqState) (int, error) {
	data, err := WrapDecodedResponse(resp, MaxDecodedBodyBytes)
	if err != nil {
		return 0, fmt.Errorf("decode bound host response: %w", err)
	}
	scanned, _, minted, merr := s.Mint.ScanAndMintResponse(state.host, data)
	if merr != nil {
		return 0, fmt.Errorf("scan bound host response: %w", merr)
	}
	resp.Body = io.NopCloser(bytes.NewReader(scanned))
	resp.ContentLength = int64(len(scanned))
	resp.Header.Del("Content-Encoding")
	resp.Header.Set("Content-Length", strconv.Itoa(len(scanned)))
	if len(minted) == 0 {
		return 0, nil
	}
	s.Redactor.Merge(s.Mint.RedactMapFor(minted))
	ids := make([]string, 0, len(minted))
	for _, m := range minted {
		ids = append(ids, m.PatternID)
	}
	s.emitAudit(AuditEvent{
		Kind: "net", Host: state.host, Port: state.port, Mode: string(ModeIntercept),
		Method: state.canon.Method, Path: state.redactedPath,
		Status: resp.StatusCode, Rule: "secret_minted", Secret: state.secretName,
		Decision: string(ActionAllow), Minted: len(minted),
		Why: fmt.Sprintf("replaced %d minted credential(s): %v", len(minted), ids),
	})
	return len(minted), nil
}

func isEventStreamResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	return strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
}

func (s *Server) resolveOrCheckInterceptAddrs(ctx context.Context, host string, port int, initialAddrs []netip.Addr, explicitIP bool) ([]netip.Addr, error) {
	if len(initialAddrs) > 0 {
		return s.Dialer.checkAddrs(initialAddrs, port, explicitIP)
	}
	return s.Dialer.resolveAndCheck(ctx, host, port, explicitIP)
}

// tlsCloseConn clears any expired write deadline before closing the underlying
// connection. crypto/tls.Conn.closeNotify sets SetWriteDeadline(time.Now())
// immediately before calling c.conn.Close() so subsequent writes fail, but on
// link.Stream an expired write deadline makes Close skip its linger and reset
// the stream, dropping already-queued HTTP response bytes and close_notify.
type tlsCloseConn struct {
	net.Conn
	canceled func() bool
}

func (c *tlsCloseConn) Close() error {
	if c.canceled == nil || !c.canceled() {
		_ = c.SetWriteDeadline(time.Time{})
	}
	return c.Conn.Close() //nolint:wrapcheck // net.Conn.Close preserves underlying error directly
}

type replayConn struct {
	net.Conn
	buf io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) {
	if c.buf != nil {
		n, err := c.buf.Read(p)
		if errors.Is(err, io.EOF) {
			c.buf = nil
			if n > 0 {
				return n, nil
			}
			return c.Conn.Read(p) //nolint:wrapcheck // net.Conn.Read preserves io.EOF and net errors
		}
		return n, err //nolint:wrapcheck // net.Conn.Read preserves io.EOF and net errors
	}
	return c.Conn.Read(p) //nolint:wrapcheck // net.Conn.Read preserves io.EOF and net errors
}

type singleConnListener struct {
	mu     sync.Mutex
	conn   net.Conn
	closed chan struct{}
	once   sync.Once
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	return &singleConnListener{
		conn:   conn,
		closed: make(chan struct{}),
	}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	c := l.conn
	l.conn = nil
	l.mu.Unlock()
	if c != nil {
		return c, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return listenerAddr("intercept-tls")
}

// interceptHandlerGate guards WaitGroup.Add against concurrent WaitGroup.Wait
// when connCtx cancels abruptly and http.Server.Serve returns while net/http
// is still dispatching a newly arrived request on the same connection.
type interceptHandlerGate struct {
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func (g *interceptHandlerGate) enter() bool {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return false
	}
	g.wg.Add(1)
	g.mu.Unlock()
	return true
}

func (g *interceptHandlerGate) leave() {
	g.wg.Done()
}

func (g *interceptHandlerGate) closeAndWait() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	g.wg.Wait()
}
