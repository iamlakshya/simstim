package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type interceptStateKey struct{}

type interceptReqState struct {
	host         string
	port         int
	canon        CanonRequest
	redactedPath string
	decRule      string
	decAudit     string
	secretName   string
	boundHost    bool
	upReader     *uploadBudgetReader
	reqBytes     int64
	audited      atomic.Bool
	evicted      atomic.Bool
	hijacked     atomic.Bool
	flow         *activeFlow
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
		vconn = newValidatingHTTP1Conn(conn, func(rejectErr error) {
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
		r = s.attachInterceptBodyControl(w, r, connCancel)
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

func isEventStreamResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	return strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
}

func (s *Server) resolveOrCheckInterceptAddrs(ctx context.Context, host string, port int, initialAddrs []netip.Addr) ([]netip.Addr, error) {
	if len(initialAddrs) > 0 {
		return s.Dialer.CheckAddrs(initialAddrs, port)
	}
	return s.Dialer.ResolveAndCheck(ctx, host, port)
}

const (
	maxDrainRejectBodyBytes         = 64 << 10
	defaultInterceptBodyReadTimeout = 30 * time.Second
	defaultDrainBodyTimeout         = 2 * time.Second
)

type interceptBodyControlKey struct{}

type interceptBodyControl struct {
	w              http.ResponseWriter
	rc             *http.ResponseController
	inspectTimeout time.Duration
	drainTimeout   time.Duration
	onTimeout      func()

	mu            sync.Mutex
	explicitDepth int
	dead          bool
}

func (s *Server) attachInterceptBodyControl(w http.ResponseWriter, r *http.Request, onTimeout func()) *http.Request {
	inspectTimeout := defaultInterceptBodyReadTimeout
	drainTimeout := defaultDrainBodyTimeout
	if s != nil {
		if s.bodyReadTimeout > 0 {
			inspectTimeout = s.bodyReadTimeout
		}
		if s.drainBodyTimeout > 0 {
			drainTimeout = s.drainBodyTimeout
		}
	}
	bc := &interceptBodyControl{
		w:              w,
		rc:             http.NewResponseController(w),
		inspectTimeout: inspectTimeout,
		drainTimeout:   drainTimeout,
		onTimeout:      onTimeout,
	}
	r = r.WithContext(context.WithValue(r.Context(), interceptBodyControlKey{}, bc))
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &boundedBodyReadCloser{rc: r.Body, req: r, bc: bc}
	}
	return r
}

func withBodyReadDeadline(r *http.Request, drain bool, fn func()) {
	if r == nil {
		fn()
		return
	}
	bc, ok := r.Context().Value(interceptBodyControlKey{}).(*interceptBodyControl)
	if !ok || bc == nil {
		fn()
		return
	}
	d := bc.inspectTimeout
	if drain {
		d = bc.drainTimeout
	}
	bc.withDeadline(r, d, fn)
}

func (bc *interceptBodyControl) markDead() {
	if bc == nil {
		return
	}
	bc.mu.Lock()
	bc.dead = true
	bc.mu.Unlock()
	if bc.w != nil {
		bc.w.Header().Set("Connection", "close")
	}
	if bc.rc != nil {
		_ = bc.rc.SetReadDeadline(time.Unix(1, 0))
	}
}

func (bc *interceptBodyControl) withDeadline(r *http.Request, d time.Duration, fn func()) {
	if bc == nil || d <= 0 {
		fn()
		return
	}
	bc.mu.Lock()
	bc.explicitDepth++
	bc.mu.Unlock()
	defer func() {
		bc.mu.Lock()
		bc.explicitDepth--
		bc.mu.Unlock()
	}()
	stop := bc.arm(r, d)
	defer stop()
	fn()
}

func (bc *interceptBodyControl) arm(r *http.Request, d time.Duration) func() {
	if bc == nil || d <= 0 {
		return func() {}
	}
	bc.mu.Lock()
	dead := bc.dead
	bc.mu.Unlock()
	if dead {
		return func() {}
	}
	deadline := time.Now().Add(d)
	if bc.rc != nil {
		if err := bc.rc.SetReadDeadline(deadline); err == nil {
			return func() {
				bc.mu.Lock()
				alreadyDead := bc.dead
				bc.mu.Unlock()
				if alreadyDead || !time.Now().Before(deadline) {
					bc.markDead()
					return
				}
				_ = bc.rc.SetReadDeadline(time.Time{})
			}
		}
	}
	var (
		mu   sync.Mutex
		done bool
	)
	timer := time.AfterFunc(d, func() {
		mu.Lock()
		if done {
			mu.Unlock()
			return
		}
		mu.Unlock()
		bc.markDead()
		if r != nil && r.Body != nil {
			_ = r.Body.Close()
		}
		if bc.onTimeout != nil {
			bc.onTimeout()
		}
	})
	return func() {
		mu.Lock()
		done = true
		mu.Unlock()
		timer.Stop()
	}
}

type boundedBodyReadCloser struct {
	rc  io.ReadCloser
	req *http.Request
	bc  *interceptBodyControl
}

func (b *boundedBodyReadCloser) Read(p []byte) (int, error) {
	b.bc.mu.Lock()
	inExplicit := b.bc.explicitDepth > 0
	b.bc.mu.Unlock()
	if inExplicit {
		n, err := b.rc.Read(p)
		if isTimeoutErr(err) {
			b.bc.markDead()
		}
		return n, err //nolint:wrapcheck // preserve io.EOF and net.Error directly
	}
	stop := b.bc.arm(b.req, b.bc.inspectTimeout)
	n, err := b.rc.Read(p)
	if isTimeoutErr(err) {
		b.bc.markDead()
	}
	stop()
	return n, err //nolint:wrapcheck // preserve io.EOF and net.Error directly
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (b *boundedBodyReadCloser) Close() error {
	return b.rc.Close() //nolint:wrapcheck // preserve underlying close error
}

// drainSmallBody reads and discards a small known-length request body before
// replying with 403/400 on HTTP/1.1 so closing the connection sends a clean
// TCP FIN rather than a TCP RST that can hide the refusal from strict clients.
func drainSmallBody(r *http.Request) {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return
	}
	if r.ContentLength > 0 && r.ContentLength <= maxDrainRejectBodyBytes {
		withBodyReadDeadline(r, true, func() {
			_, _ = io.CopyN(io.Discard, r.Body, r.ContentLength)
		})
	}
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
