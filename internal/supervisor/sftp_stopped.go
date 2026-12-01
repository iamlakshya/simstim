package supervisor

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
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
	guestSt, err := ss.link.Open(octx, link.KindSFTP, guest.SFTPHeader{Session: reloaded.ID, WorkDir: workDir})
	ocancel()
	if err != nil {
		return fail("session_gone", "could not open guest sftp stream: "+err.Error(), "Try again.")
	}
	if err := writeResp(proto.Response{ID: reqID, OK: true}); err != nil {
		_ = guestSt.Close()
		return true
	}

	cliConn := newStdioNetConn(r, out)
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

// stdioNetConn adapts a bridge's bufio.Reader and io.Writer to net.Conn for
// splicing a stopped-sandbox link stream without an intermediate socket.
// Reads flow through an io.Pipe so Close unblocks Read immediately even when
// the caller's stdin stays open.
type stdioNetConn struct {
	pr        *io.PipeReader
	pw        *io.PipeWriter
	w         io.Writer
	closeOnce sync.Once
	closed    chan struct{}
}

func newStdioNetConn(r *bufio.Reader, w io.Writer) *stdioNetConn {
	pr, pw := io.Pipe()
	c := &stdioNetConn{
		pr:     pr,
		pw:     pw,
		w:      w,
		closed: make(chan struct{}),
	}
	go func() {
		_, err := io.Copy(pw, r)
		_ = pw.CloseWithError(err)
	}()
	return c
}

func (c *stdioNetConn) Read(p []byte) (int, error) {
	n, err := c.pr.Read(p)
	if errors.Is(err, io.ErrClosedPipe) {
		return n, net.ErrClosed
	}
	return n, err //nolint:wrapcheck // net.Conn pass-through
}

func (c *stdioNetConn) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	return c.w.Write(p) //nolint:wrapcheck // net.Conn pass-through
}

func (c *stdioNetConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		_ = c.pw.CloseWithError(net.ErrClosed)
		_ = c.pr.CloseWithError(net.ErrClosed)
	})
	return nil
}

func (c *stdioNetConn) LocalAddr() net.Addr         { return stdioAddr("bridge") }
func (c *stdioNetConn) RemoteAddr() net.Addr        { return stdioAddr("client") }
func (c *stdioNetConn) SetDeadline(time.Time) error { return nil }
func (c *stdioNetConn) SetReadDeadline(time.Time) error {
	return nil
}
func (c *stdioNetConn) SetWriteDeadline(time.Time) error {
	return nil
}

type stdioAddr string

func (a stdioAddr) Network() string { return "pipe" }
func (a stdioAddr) String() string  { return "stdio:" + string(a) }
