package supervisor

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/wall/chv"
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
	if m == nil || (m.Wall == nil && m.SandboxOf == "") {
		return fail("bad_request", "session is not walled", "Connect to an unwalled session directly.")
	}
	rootID := m.ID
	if m.SandboxOf != "" {
		rootID = m.SandboxOf
	}
	unlock, err := host.LockSessionWait(rootID, 5*time.Second)
	if err != nil {
		return fail("busy", err.Error(), "Wait a moment and try again.")
	}
	defer unlock()

	reloaded, err := host.LoadManifest(rootID)
	if err != nil {
		return fail("not_found", "no session "+rootID, "List sessions with ls.")
	}
	if reloaded.Wall == nil {
		return fail("bad_request", "session is not walled", "Connect to an unwalled session directly.")
	}
	probeCtx, probeCancel := context.WithTimeout(context.Background(), time.Second)
	probeConn, derr := (&net.Dialer{Timeout: time.Second}).DialContext(probeCtx, "unix", paths.Socket(reloaded.ID))
	probeCancel()
	if derr == nil {
		_ = probeConn.Close()
		return fail("busy", "session "+reloaded.Name+" started while opening SFTP", "Run the command again.")
	}
	if isMicroVMDriver(reloaded.Wall.Driver) && (reloaded.Wall.MemoryKept || host.HasMemorySnapshot(reloaded.ID)) {
		return fail("memory_kept",
			fmt.Sprintf("session %s has saved memory; cannot open SFTP on its stopped disk without waking it", reloaded.Name),
			"Resume the session first, or discard saved memory with plain stop before copying files from a stopped session.")
	}
	if err := paths.EnsurePrivateDir(paths.RuntimeDir()); err != nil {
		return fail("sandbox_boot", "could not prepare runtime dir: "+err.Error(), "Check host doctor and try again.")
	}
	tmpDir, err := os.MkdirTemp(paths.RuntimeDir(), "sftp-sb-*")
	if err != nil {
		return fail("sandbox_boot", "could not create temp sandbox folder: "+err.Error(), "Check host doctor and try again.")
	}
	defer os.RemoveAll(tmpDir)

	sb, err := buildBundleSandbox(reloaded, tmpDir)
	if err != nil {
		return fail("sandbox_boot", err.Error(), "Check host doctor and try again.")
	}
	bootTimeout := 20 * time.Second
	if isMicroVMDriver(reloaded.Wall.Driver) {
		bootTimeout = chv.DefaultBootTimeout
	}
	bootCtx, bootCancel := context.WithTimeout(context.Background(), bootTimeout)
	conn, err := sb.Start(bootCtx)
	bootCancel()
	if err != nil {
		_ = sb.Destroy()
		return fail("sandbox_boot", "could not start temporary SFTP sandbox: "+err.Error(), "Check host doctor and try again.")
	}

	sess := link.New(conn, link.Supervisor, link.Options{})
	defer func() {
		_ = sess.Close()
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = sb.Stop(stopCtx, 2*time.Second)
		stopCancel()
		_ = sb.Wait()
		_ = sb.Destroy()
	}()

	workDir := reloaded.Cwd
	if reloaded.Wall != nil && reloaded.Wall.WorkspaceGuest != "" && workDir == "" {
		workDir = reloaded.Wall.WorkspaceGuest
	}
	octx, ocancel := context.WithTimeout(context.Background(), streamOpenTimeout)
	guestSt, err := sess.Open(octx, link.KindSFTP, guest.SFTPHeader{Session: reloaded.ID, WorkDir: workDir})
	ocancel()
	if err != nil {
		return fail("session_gone", "could not open guest sftp stream: "+err.Error(), "Try again.")
	}
	if err := writeResp(proto.Response{ID: reqID, OK: true}); err != nil {
		_ = guestSt.Close()
		return true
	}

	cliLink := link.New(&stdioNetConn{r: r, w: out}, link.Supervisor, link.Options{
		Opener:               link.BridgeOpener,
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
type stdioNetConn struct {
	r *bufio.Reader
	w io.Writer
}

func (c *stdioNetConn) Read(p []byte) (int, error)  { return c.r.Read(p) }  //nolint:wrapcheck // net.Conn pass-through
func (c *stdioNetConn) Write(p []byte) (int, error) { return c.w.Write(p) } //nolint:wrapcheck // net.Conn pass-through
func (c *stdioNetConn) Close() error                { return nil }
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
