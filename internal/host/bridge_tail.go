package host

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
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
		return buf, false, oversized, rawLen, fmt.Errorf("read line: %w", ferr)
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

// drain reads at most maxChunkBytes from t.path, honouring ctx cancellation,
// and reports whether additional unread bytes remain in the file so callers can
// continue draining bounded batches without waiting for another watch event.
func (t *boundedFileTailer) drain(ctx context.Context, onLine func(line []byte, oversized bool, fi os.FileInfo) error) (more bool, err error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
	f, err := diag.OpenPlain(t.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("open %s: %w", t.path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return false, fmt.Errorf("stat %s: %w", t.path, err)
	}
	ino := fileInode(fi)
	if (t.inode != 0 && ino != 0 && ino != t.inode) || fi.Size() < t.offset {
		t.offset = 0
		t.inode = ino
		t.partial = nil
		t.droppingOversized = false
	}
	remaining := fi.Size() - t.offset
	if remaining <= 0 {
		return false, nil
	}
	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return false, fmt.Errorf("seek %s: %w", t.path, err)
	}
	maxChunk := t.maxChunkBytes
	if maxChunk <= 0 {
		maxChunk = maxSessionLogFileBytes
	}
	maxLine := t.maxLineBytes
	if maxLine <= 0 {
		maxLine = maxSessionLogRedactBytes
	}
	t.inode = ino

	batchLimit := min(remaining, maxChunk)
	readTotal, err := t.readBatch(ctx, f, batchLimit, maxLine, fi, onLine)
	if err != nil {
		return false, err
	}
	return remaining > batchLimit && readTotal >= batchLimit, nil
}

func (t *boundedFileTailer) readBatch(ctx context.Context, f io.Reader, batchLimit int64, maxLine int, fi os.FileInfo, onLine func(line []byte, oversized bool, fi os.FileInfo) error) (int64, error) {
	buf := make([]byte, min(batchLimit, int64(64<<10)))
	lr := io.LimitReader(f, batchLimit)
	var readTotal int64
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return readTotal, err
			}
		}
		n, rerr := lr.Read(buf)
		readTotal += int64(n)
		if n > 0 {
			if err := t.consumeChunk(buf[:n], maxLine, fi, onLine); err != nil {
				return readTotal, err
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return readTotal, nil
			}
			return readTotal, fmt.Errorf("read %s: %w", t.path, rerr)
		}
	}
}

func (t *boundedFileTailer) drainAll(ctx context.Context, onLine func(line []byte, oversized bool, fi os.FileInfo) error) error {
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		more, err := t.drain(ctx, onLine)
		if err != nil || !more {
			return err
		}
	}
}

func (t *boundedFileTailer) consumeChunk(data []byte, maxLine int, fi os.FileInfo, onLine func(line []byte, oversized bool, fi os.FileInfo) error) error {
	for len(data) > 0 {
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			t.offset += int64(len(data))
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
		t.offset += int64(len(chunk))
		if t.droppingOversized || len(t.partial)+len(chunk) > maxLine {
			t.partial = nil
			t.droppingOversized = false
			if err := onLine(nil, true, fi); err != nil {
				return err
			}
			continue
		}
		t.partial = append(t.partial, chunk...)
		line := t.partial
		t.partial = nil
		if err := onLine(line, false, fi); err != nil {
			return err
		}
	}
	return nil
}

// openBoundedTailReader returns a buffered reader capped to the newest
// maxFileBytes of f. When size exceeds maxFileBytes, it seeks to the tail
// window and discards the partial leading line before returning.
func openBoundedTailReader(f *os.File, size, maxFileBytes int64, maxLineBytes int, label string) (r *bufio.Reader, offset int64, done bool, err error) {
	if size > maxFileBytes {
		offset = size - maxFileBytes
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, 0, false, fmt.Errorf("seek %s: %w", label, err)
		}
	}
	r = bufio.NewReaderSize(io.LimitReader(f, maxFileBytes), 64<<10)
	if offset == 0 {
		return r, 0, false, nil
	}
	// Discard the partial first line after seeking into the tail window.
	_, complete, _, rawLen, rerr := readBoundedLine(r, maxLineBytes)
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		return nil, 0, false, fmt.Errorf("scan %s: %w", label, rerr)
	}
	offset += rawLen
	if !complete || errors.Is(rerr, io.EOF) {
		return r, offset, true, nil
	}
	return r, offset, false, nil
}

// tailRing retains at most limit most recent items in chronological order.
type tailRing[T any] struct {
	limit   int
	items   []T
	head    int
	wrapped bool
}

func (r *tailRing[T]) push(v T) {
	if r.limit <= 0 {
		return
	}
	if len(r.items) < r.limit {
		r.items = append(r.items, v)
		return
	}
	r.items[r.head] = v
	r.head = (r.head + 1) % r.limit
	r.wrapped = true
}

func (r *tailRing[T]) entries() []T {
	if r.items == nil {
		return []T{}
	}
	if !r.wrapped {
		return r.items
	}
	out := make([]T, 0, r.limit)
	out = append(out, r.items[r.head:]...)
	out = append(out, r.items[:r.head]...)
	return out
}
