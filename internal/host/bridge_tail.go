package host

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

// bridgeStdioConn wraps the bridge's buffered stdin reader and raw stdout
// writer as a net.Conn so the bridge can serve streaming ops (`events.watch`,
// `policy.log.watch`, `logs.watch`) directly over internal/link (spec 10.5).
// It preserves underlying deadlines and closers so Close() unblocks both
// directions of I/O before link.Session.Close() joins its goroutines.
type bridgeStdioConn struct {
	rawIn  io.Reader
	r      *bufio.Reader
	w      io.Writer
	closed atomic.Bool
	once   sync.Once
	done   chan struct{}
}

func newBridgeStdioConn(rawIn io.Reader, r *bufio.Reader, w io.Writer) *bridgeStdioConn {
	if rawIn == nil {
		rawIn = r
	}
	return &bridgeStdioConn{
		rawIn: rawIn,
		r:     r,
		w:     w,
		done:  make(chan struct{}),
	}
}

func (c *bridgeStdioConn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.r.Read(p)
	if err != nil && c.closed.Load() {
		return n, net.ErrClosed
	}
	return n, err //nolint:wrapcheck // net.Conn pass-through
}

func (c *bridgeStdioConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.w.Write(p)
	if err != nil && c.closed.Load() {
		return n, net.ErrClosed
	}
	return n, err //nolint:wrapcheck // net.Conn pass-through
}

func (c *bridgeStdioConn) Close() error {
	var errs []error
	c.once.Do(func() {
		c.closed.Store(true)
		close(c.done)
		now := time.Now()
		_ = c.SetReadDeadline(now)
		_ = c.SetWriteDeadline(now)
		inCloser, _ := c.rawIn.(io.Closer)
		outCloser, _ := c.w.(io.Closer)
		if inCloser != nil {
			if err := inCloser.Close(); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, os.ErrClosed) {
				errs = append(errs, err)
			}
		}
		if outCloser != nil && !sameCloser(inCloser, outCloser) {
			if err := outCloser.Close(); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, os.ErrClosed) {
				errs = append(errs, err)
			}
		}
	})
	return errors.Join(errs...)
}

func sameCloser(a, b io.Closer) bool {
	if a == nil || b == nil {
		return false
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	return ta == tb && ta.Comparable() && a == b
}

func (c *bridgeStdioConn) LocalAddr() net.Addr  { return bridgeAddr("bridge") }
func (c *bridgeStdioConn) RemoteAddr() net.Addr { return bridgeAddr("client") }

func (c *bridgeStdioConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *bridgeStdioConn) SetReadDeadline(t time.Time) error {
	if d, ok := c.rawIn.(interface{ SetReadDeadline(time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}
	if d, ok := c.rawIn.(interface{ SetDeadline(time.Time) error }); ok {
		return d.SetDeadline(t)
	}
	return nil
}

func (c *bridgeStdioConn) SetWriteDeadline(t time.Time) error {
	if d, ok := c.w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return d.SetWriteDeadline(t)
	}
	if d, ok := c.w.(interface{ SetDeadline(time.Time) error }); ok {
		return d.SetDeadline(t)
	}
	return nil
}

type bridgeAddr string

func (a bridgeAddr) Network() string { return "pipe" }
func (a bridgeAddr) String() string  { return string(a) }

// serveBridgeLinkStream upgrades a dedicated bridge connection into a single
// internal/link KindEvents stream, emits any initial snapshot, and optionally
// follows changes across watchDirs until the bridge context, link, client
// stream or onChange terminates.
func (b *bridge) serveBridgeLinkStream(
	ctx context.Context,
	reqID uint64,
	openArgs any,
	r *bufio.Reader,
	out io.Writer,
	emitSnapshot func(st *link.Stream) error,
	follow bool,
	watchDirs []string,
	onChange func(ctx context.Context, st *link.Stream) error,
) bool {
	if err := b.writeJSON(proto.TResponse, proto.Response{ID: reqID, OK: true}); err != nil {
		b.failTransport(err)
		return true
	}

	conn := newBridgeStdioConn(b.rawIn, r, out)
	cliLink := link.New(conn, link.Supervisor, link.Options{
		Opener:               link.BridgeOpener(),
		AllowVersionMismatch: true,
		MaxSupervisorStreams: 4,
		MaxGuestStreams:      1,
	})
	defer cliLink.Close()

	octx, ocancel := context.WithTimeout(ctx, 10*time.Second)
	st, err := cliLink.Open(octx, link.KindEvents, openArgs)
	ocancel()
	if err != nil {
		return true
	}
	defer st.Close()

	if emitSnapshot != nil {
		if serr := emitSnapshot(st); serr != nil {
			if ctx.Err() == nil && !st.PeerGone() {
				_ = st.CloseRefused()
			}
			return true
		}
	}
	if !follow {
		_ = st.CloseWrite()
		return true
	}

	for _, dir := range watchDirs {
		if dir != "" {
			_ = paths.EnsurePrivateDir(dir)
		}
	}

	fctx, fcancel := context.WithCancel(ctx)
	var watchWG sync.WaitGroup
	watchWG.Add(2)
	go func() {
		defer watchWG.Done()
		select {
		case <-cliLink.Done():
			fcancel()
		case <-fctx.Done():
		}
	}()
	go func() {
		defer watchWG.Done()
		buf := make([]byte, 64)
		for {
			if _, rerr := st.Read(buf); rerr != nil {
				fcancel()
				return
			}
		}
	}()

	werr := watchLogDirs(fctx, watchDirs, func() error { return onChange(fctx, st) })
	streamErr := werr != nil && ctx.Err() == nil && fctx.Err() == nil && !st.PeerGone()
	fcancel()
	if streamErr {
		_ = st.CloseRefused()
	} else {
		_ = st.Close()
	}
	_ = cliLink.Close()
	watchWG.Wait()
	return true
}
