package egress

import (
	"context"
	"errors"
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
	allowSlash bool
	tunnelDec  Decision
}

func (t interceptTarget) upstreamScheme() string {
	if t.scheme != "" {
		return t.scheme
	}
	return "https"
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

const maxDrainRejectBodyBytes = 64 << 10

// drainSmallBody reads and discards a small known-length request body before
// replying with 403/400 on HTTP/1.1 so closing the connection sends a clean
// TCP FIN rather than a TCP RST that can hide the refusal from strict clients.
func drainSmallBody(r *http.Request) {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return
	}
	if r.ContentLength > 0 && r.ContentLength <= maxDrainRejectBodyBytes {
		_, _ = io.CopyN(io.Discard, r.Body, r.ContentLength)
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
