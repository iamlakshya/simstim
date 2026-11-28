package egress

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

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
