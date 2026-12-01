package host

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/diag"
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
	onChange func(st *link.Stream) error,
) bool {
	if err := b.w.WriteJSON(proto.TResponse, proto.Response{ID: reqID, OK: true}); err != nil {
		b.failTransport()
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
		if err := emitSnapshot(st); err != nil {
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

	_ = watchLogDirs(fctx, watchDirs, func() error { return onChange(st) })
	fcancel()
	_ = st.Close()
	_ = cliLink.Close()
	watchWG.Wait()
	return true
}

// readBoundedLine reads one '\n'-terminated line from r, capping buffered
// bytes at maxBytes. Lines longer than maxBytes are discarded up to the next
// '\n' or EOF without allocating extra memory; rawLen always reports the exact
// byte count consumed so callers keep accurate file offsets.
func readBoundedLine(r *bufio.Reader, maxBytes int) (line []byte, complete, oversized bool, rawLen int64, err error) {
	var buf []byte
	for {
		frag, ferr := r.ReadSlice('\n')
		rawLen += int64(len(frag))
		if !oversized {
			if len(buf)+len(frag) > maxBytes {
				buf = nil
				oversized = true
			} else if len(frag) > 0 {
				buf = append(buf, frag...)
			}
		}
		if ferr == nil {
			return buf, true, oversized, rawLen, nil
		}
		if errors.Is(ferr, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(ferr, io.EOF) {
			return buf, false, oversized, rawLen, io.EOF
		}
		return buf, false, oversized, rawLen, ferr
	}
}

// boundedFileTailer incrementally tails one plain file with single-open
// rotation detection, bounded chunk reads, and a bounded partial-line buffer.
type boundedFileTailer struct {
	path              string
	offset            int64
	inode             uint64
	maxChunkBytes     int64
	maxLineBytes      int
	partial           []byte
	droppingOversized bool
}

func (t *boundedFileTailer) drain(onLine func(line []byte, oversized bool, fi os.FileInfo) error) error {
	f, err := diag.OpenPlain(t.path)
	if err != nil {
		return nil //nolint:nilerr // file may not exist yet or be mid-rotation
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil //nolint:nilerr // retry on next event
	}
	ino := fileInode(fi)
	if (t.inode != 0 && ino != 0 && ino != t.inode) || fi.Size() < t.offset {
		t.offset = 0
		t.inode = ino
		t.partial = nil
		t.droppingOversized = false
	}
	if fi.Size() == t.offset {
		return nil
	}
	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return nil //nolint:nilerr // retry on next event
	}
	maxChunk := t.maxChunkBytes
	if maxChunk <= 0 {
		maxChunk = maxSessionLogFileBytes
	}
	maxLine := t.maxLineBytes
	if maxLine <= 0 {
		maxLine = maxSessionLogRedactBytes
	}
	data, err := io.ReadAll(io.LimitReader(f, maxChunk))
	if err != nil && len(data) == 0 {
		return nil //nolint:nilerr // transient read failure; retry on next event
	}
	t.offset += int64(len(data))
	t.inode = ino

	for len(data) > 0 {
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			if !t.droppingOversized {
				if len(t.partial)+len(data) > maxLine {
					t.partial = nil
					t.droppingOversized = true
				} else {
					t.partial = append(t.partial, data...)
				}
			}
			return nil
		}
		chunk := data[:idx+1]
		data = data[idx+1:]
		if t.droppingOversized || len(t.partial)+len(chunk) > maxLine {
			t.partial = nil
			t.droppingOversized = false
			if err := onLine(nil, true, fi); err != nil {
				return err
			}
			continue
		}
		line := append(t.partial, chunk...)
		t.partial = nil
		if err := onLine(line, false, fi); err != nil {
			return err
		}
	}
	return nil
}
