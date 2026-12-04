package guest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/link"
)

const (
	maxLoopbackProxyConns = 256
	maxLocalSocketConns   = 64
)

// StreamOpener opens an egress link stream to the host's egress process.
type StreamOpener interface {
	OpenEgress(ctx context.Context, hdr api.EgressStreamHeader) (*link.Stream, error)
}

// Proxy listens on loopback TCP socket(s) inside the sandbox's network
// namespace and forwards every connection verbatim over a KindEgress link
// stream to the trusted egress process. It parses no HTTP inside the guest.
type Proxy struct {
	opener    StreamOpener
	listeners []net.Listener
	sem       chan struct{}
	closeCh   chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// ListenProxy binds addrs inside the caller's network namespace. If addrs is
// empty, it binds 127.0.0.1:3128 and, when IPv6 loopback is available,
// [::1]:3128.
func ListenProxy(ctx context.Context, opener StreamOpener, addrs ...string) (*Proxy, error) {
	if opener == nil {
		return nil, errors.New("guest proxy: opener is required. Try: pass an egress link opener")
	}
	lc := net.ListenConfig{}
	if len(addrs) == 0 {
		l4, err := lc.Listen(ctx, "tcp4", "127.0.0.1:3128")
		if err != nil {
			return nil, fmt.Errorf("guest proxy: listen on 127.0.0.1:3128: %w. Try: check loopback inside the sandbox", err)
		}
		listeners := []net.Listener{l4}
		if l6, err := lc.Listen(ctx, "tcp6", "[::1]:3128"); err == nil {
			listeners = append(listeners, l6)
		}
		return &Proxy{opener: opener, listeners: listeners, sem: make(chan struct{}, maxLoopbackProxyConns), closeCh: make(chan struct{})}, nil
	}
	listeners := make([]net.Listener, 0, len(addrs))
	for _, addr := range addrs {
		l, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			for _, prev := range listeners {
				_ = prev.Close()
			}
			return nil, fmt.Errorf("guest proxy: listen on %s: %w. Try: check the guest loopback address", addr, err)
		}
		listeners = append(listeners, l)
	}
	return &Proxy{opener: opener, listeners: listeners, sem: make(chan struct{}, maxLoopbackProxyConns), closeCh: make(chan struct{})}, nil
}

// Addr returns the primary listener's address.
func (p *Proxy) Addr() net.Addr {
	if len(p.listeners) == 0 {
		return nil
	}
	return p.listeners[0].Addr()
}

func serveContext(parent context.Context, closeCh <-chan struct{}) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	if closeCh == nil {
		return ctx, cancel
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-closeCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, func() {
		cancel()
		<-done
	}
}

// Serve accepts guest connections until ctx is cancelled or Close is called.
func (p *Proxy) Serve(ctx context.Context) {
	serveCtx, stopServe := serveContext(ctx, p.closeCh)
	defer stopServe()
	stop := context.AfterFunc(serveCtx, func() { _ = p.Close() })
	defer stop()
	for _, l := range p.listeners {
		p.wg.Add(1)
		go func(lis net.Listener) {
			defer p.wg.Done()
			p.acceptLoop(serveCtx, lis)
		}(l)
	}
	p.wg.Wait()
}

func (p *Proxy) acceptLoop(ctx context.Context, l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		if !acquireConnSlot(p.sem) {
			rejectExcessConn(conn)
			continue
		}
		p.wg.Add(1)
		go func(c net.Conn) {
			defer releaseConnSlot(p.sem)
			defer p.wg.Done()
			p.forward(ctx, c)
		}(conn)
	}
}

type closeWriter interface {
	CloseWrite() error
}

func acquireConnSlot(sem chan struct{}) bool {
	if sem == nil {
		return true
	}
	select {
	case sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func releaseConnSlot(sem chan struct{}) {
	if sem != nil {
		<-sem
	}
}

func rejectExcessConn(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = conn.Close()
}

// copyOneWay copies src into dst and half-closes dst's write side if supported.
func copyOneWay(dst io.Writer, src io.Reader) {
	_, _ = io.Copy(dst, src)
	if cw, ok := dst.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

// spliceLinkStream relays bytes bidirectionally between conn and st, tearing
// down both ends if ctx is cancelled and propagating half-closes. When
// rstOnRefused is true, link.ErrRefused from st resets a TCP client with RST.
func spliceLinkStream(ctx context.Context, conn net.Conn, st *link.Stream, rstOnRefused bool) {
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		_ = st.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyOneWay(st, conn)
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(conn, st)
		if rstOnRefused && errors.Is(err, link.ErrRefused) {
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = conn.Close()
			return
		}
		if cw, ok := conn.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = conn.Close()
		}
	}()
	wg.Wait()
}

func (p *Proxy) forward(ctx context.Context, client net.Conn) {
	defer func() { _ = client.Close() }()
	st, err := p.opener.OpenEgress(ctx, api.EgressStreamHeader{Via: "explicit"})
	if err != nil {
		return
	}
	defer func() { _ = st.Close() }()
	spliceLinkStream(ctx, client, st, true)
}

// Close closes every guest loopback listener and cancels active connections.
func (p *Proxy) Close() error {
	p.closeOnce.Do(func() {
		if p.closeCh != nil {
			close(p.closeCh)
		}
	})
	var first error
	for _, l := range p.listeners {
		if err := l.Close(); err != nil && first == nil && !errors.Is(err, net.ErrClosed) {
			first = err
		}
	}
	return first
}
