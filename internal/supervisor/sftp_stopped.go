package supervisor

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

// ServeStoppedSFTP boots a temporary no-agent, no-network, no-secrets sandbox
// for stopped or exited walled session m, relays one internal/link SFTP stream
// between the client bridge and guest init (with StateDirs mounted so
// conversation pull-back works after stop or exit), and tears down the
// temporary sandbox when the stream closes (decision 0067).
func ServeStoppedSFTP(m *host.Manifest, reqID uint64, r *bufio.Reader, out io.Writer, writeResp func(proto.Response) error) bool {
	return ServeStoppedSFTPWithCancel(m, reqID, r, out, writeResp, nil, nil)
}

// ServeStoppedSFTPWithCancel is like ServeStoppedSFTP and invokes cancelRead
// and cancelWrite when closing the bridge stdio adapter so blocked reads and
// writes unwind cleanly and both internal pumps are joined before returning.
func ServeStoppedSFTPWithCancel(
	m *host.Manifest,
	reqID uint64,
	r *bufio.Reader,
	out io.Writer,
	writeResp func(proto.Response) error,
	cancelRead, cancelWrite func(),
) bool {
	fail := func(code, msg, hint string) bool {
		_ = writeResp(proto.Response{
			ID:    reqID,
			Error: &proto.Error{Code: code, Message: msg, Hint: hint},
		})
		return false
	}
	ss, perr := openStoppedSandbox(m, "sftp-sb-*", "open SFTP on")
	if perr != nil {
		return fail(perr.Code, perr.Message, perr.Hint)
	}
	defer ss.Close()

	reloaded := ss.primary
	workDir := reloaded.Cwd
	if reloaded.Wall != nil && reloaded.Wall.WorkspaceGuest != "" && workDir == "" {
		workDir = reloaded.Wall.WorkspaceGuest
	}
	octx, ocancel := context.WithTimeout(context.Background(), streamOpenTimeout)
	guestSt, err := ss.link.Open(octx, link.KindSFTP, guest.SFTPHeader{WorkDir: workDir})
	ocancel()
	if err != nil {
		return fail("session_gone", "could not open guest sftp stream: "+err.Error(), "Try again.")
	}
	if err := writeResp(proto.Response{ID: reqID, OK: true}); err != nil {
		_ = guestSt.Close()
		return true
	}

	cliConn := newStdioNetConnWithCancel(r, out, cancelRead, cancelWrite)
	cliLink := link.New(cliConn, link.Supervisor, link.Options{
		Opener:               link.BridgeOpener(),
		AllowVersionMismatch: true,
		MaxSupervisorStreams: 4,
		MaxGuestStreams:      1,
	})
	cctx, ccancel := context.WithTimeout(context.Background(), streamOpenTimeout)
	cliSt, err := cliLink.Open(cctx, link.KindSFTP, nil)
	ccancel()
	if err != nil {
		_ = guestSt.Close()
		_ = cliLink.Close()
		return true
	}

	if aud, aerr := openAuditLog(paths.AuditLog(reloaded.ID)); aerr == nil {
		aud.Record(AuditEntry{
			Event:   "sftp_stopped",
			Session: reloaded.ID,
			Wall:    reloaded.Wall.Level,
			Driver:  reloaded.Wall.Driver,
		})
		_ = aud.Close()
	}

	spliceBridgeStreams(cliSt, guestSt)
	_ = guestSt.Close()
	_ = cliSt.Close()
	_ = cliLink.Close()
	return true
}

type stdioWriteResult struct {
	n   int
	err error
}

type stdioWriteReq struct {
	data []byte
	done chan stdioWriteResult
}

// stdioNetConn adapts a bridge's bufio.Reader and io.Writer to net.Conn for
// splicing a stopped-sandbox link stream without an intermediate socket.
// Reads flow through an internal net.Pipe for real read deadlines and instant
// close unblocking; writes flow through an owned writer goroutine so Close and
// SetWriteDeadline unblock callers immediately even when w.Write is stalled.
// When cancelRead/cancelWrite callbacks are supplied, Close interrupts the
// underlying I/O and joins both pump goroutines before returning.
type stdioNetConn struct {
	rCli        net.Conn
	rPump       net.Conn
	w           io.Writer
	cancelRead  func()
	cancelWrite func()

	writeCh   chan stdioWriteReq
	readDone  chan struct{}
	writeDone chan struct{}
	closed    chan struct{}
	closeOnce sync.Once

	dlMu        sync.Mutex
	writeClosed bool
	writeDL     time.Time
	writeDLCh   chan struct{}
}

func newStdioNetConn(r *bufio.Reader, w io.Writer) *stdioNetConn {
	return newStdioNetConnWithCancel(r, w, nil, nil)
}

func newStdioNetConnWithCancel(r *bufio.Reader, w io.Writer, cancelRead, cancelWrite func()) *stdioNetConn {
	rCli, rPump := net.Pipe()
	c := &stdioNetConn{
		rCli:        rCli,
		rPump:       rPump,
		w:           w,
		cancelRead:  cancelRead,
		cancelWrite: cancelWrite,
		writeCh:     make(chan stdioWriteReq),
		readDone:    make(chan struct{}),
		writeDone:   make(chan struct{}),
		closed:      make(chan struct{}),
		writeDLCh:   make(chan struct{}),
	}
	go func() {
		defer close(c.readDone)
		_, _ = io.Copy(rPump, r)
		_ = rPump.Close()
	}()
	go func() {
		defer close(c.writeDone)
		for {
			select {
			case <-c.closed:
				return
			case req := <-c.writeCh:
				select {
				case <-c.closed:
					req.done <- stdioWriteResult{err: net.ErrClosed}
					return
				default:
				}
				n, err := c.w.Write(req.data)
				req.done <- stdioWriteResult{n: n, err: err}
			}
		}
	}()
	return c
}

func (c *stdioNetConn) Read(p []byte) (int, error) {
	n, err := c.rCli.Read(p)
	if errors.Is(err, io.ErrClosedPipe) {
		return n, net.ErrClosed
	}
	return n, err //nolint:wrapcheck // net.Conn pass-through
}

func (c *stdioNetConn) writeDeadlineSnapshot() (time.Time, <-chan struct{}) {
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	return c.writeDL, c.writeDLCh
}

func (c *stdioNetConn) writeTimer(dl time.Time) (*time.Timer, <-chan time.Time, bool) {
	if dl.IsZero() {
		return nil, nil, false
	}
	wait := time.Until(dl)
	if wait <= 0 {
		return nil, nil, true
	}
	t := time.NewTimer(wait)
	return t, t.C, false
}

func (c *stdioNetConn) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}

	req := stdioWriteReq{
		data: append([]byte(nil), p...),
		done: make(chan stdioWriteResult, 1),
	}

	sent := false
	for !sent {
		dl, dlCh := c.writeDeadlineSnapshot()
		t, timeoutCh, expired := c.writeTimer(dl)
		if expired {
			return 0, os.ErrDeadlineExceeded
		}
		select {
		case <-c.closed:
			stopTimer(t)
			return 0, net.ErrClosed
		case <-timeoutCh:
			return 0, os.ErrDeadlineExceeded
		case <-dlCh:
			stopTimer(t)
		case c.writeCh <- req:
			stopTimer(t)
			sent = true
		}
	}

	for {
		dl, dlCh := c.writeDeadlineSnapshot()
		t, timeoutCh, expired := c.writeTimer(dl)
		if expired {
			return 0, os.ErrDeadlineExceeded
		}
		select {
		case res := <-req.done:
			stopTimer(t)
			return res.n, res.err
		case <-c.closed:
			stopTimer(t)
			return 0, net.ErrClosed
		case <-timeoutCh:
			return 0, os.ErrDeadlineExceeded
		case <-dlCh:
			stopTimer(t)
		}
	}
}

func stopTimer(t *time.Timer) {
	if t != nil {
		t.Stop()
	}
}

const defaultStdioCloseJoinWait = 2 * time.Second

// stdioCloseJoinWaitForTest overrides defaultStdioCloseJoinWait in tests so
// close-bound tests run quickly without mutating production defaults.
var stdioCloseJoinWaitForTest time.Duration

func effectiveStdioCloseJoinWait() time.Duration {
	if stdioCloseJoinWaitForTest > 0 {
		return stdioCloseJoinWaitForTest
	}
	return defaultStdioCloseJoinWait
}

func waitPumpDone(done <-chan struct{}, limit time.Duration) {
	if limit <= 0 {
		select {
		case <-done:
		default:
		}
		return
	}
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

func (c *stdioNetConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		_ = c.rCli.Close()
		_ = c.rPump.Close()
		if c.cancelRead != nil {
			c.cancelRead()
		}
		c.dlMu.Lock()
		c.writeClosed = true
		if c.cancelWrite != nil {
			c.cancelWrite()
		} else if wd, ok := c.w.(interface{ SetWriteDeadline(time.Time) error }); ok {
			_ = wd.SetWriteDeadline(time.Unix(1, 0))
		}
		c.dlMu.Unlock()
		joinWait := effectiveStdioCloseJoinWait()
		if c.cancelRead != nil {
			waitPumpDone(c.readDone, joinWait)
		}
		waitPumpDone(c.writeDone, joinWait)
	})
	return nil
}

func (c *stdioNetConn) LocalAddr() net.Addr  { return stdioAddr("bridge") }
func (c *stdioNetConn) RemoteAddr() net.Addr { return stdioAddr("client") }

func (c *stdioNetConn) SetDeadline(t time.Time) error {
	errR := c.SetReadDeadline(t)
	errW := c.SetWriteDeadline(t)
	if errR != nil {
		return errR
	}
	return errW
}

func (c *stdioNetConn) SetReadDeadline(t time.Time) error {
	return c.rCli.SetReadDeadline(t) //nolint:wrapcheck // net.Conn pass-through
}

func (c *stdioNetConn) SetWriteDeadline(t time.Time) error {
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	if c.writeClosed {
		return net.ErrClosed
	}
	c.writeDL = t
	close(c.writeDLCh)
	c.writeDLCh = make(chan struct{})
	if wd, ok := c.w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = wd.SetWriteDeadline(t)
	}
	return nil
}

type stdioAddr string

func (a stdioAddr) Network() string { return "pipe" }
func (a stdioAddr) String() string  { return "stdio:" + string(a) }
