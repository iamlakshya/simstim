package host

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

// WalledStoppedSFTP serves one SFTP link stream inside a short-lived sandbox
// for a stopped or exited walled session (no agent, no network, no secrets).
// cmd/host and hosttest assign supervisor.ServeStoppedSFTPWithCancel here to
// keep internal/host free of an import cycle with internal/supervisor.
var WalledStoppedSFTP func(m *Manifest, reqID uint64, r *bufio.Reader, out io.Writer, writeResp func(proto.Response) error, cancelRead, cancelWrite func()) bool

// isStreamingOp reports whether op switches its dedicated bridge connection
// into raw link-frame relay mode after its TResponse (isolation spec 10.5).
func isStreamingOp(op string) bool {
	return api.IsStreamingBridgeOp(op)
}

// serveStream handles a streaming op synchronously on the bridge connection.
// After forwarding the supervisor's OK TResponse, it passes all subsequent
// link frames between client and supervisor unchanged (spec 10.5) and returns
// true so RunBridge exits when the stream ends.
func (b *bridge) serveStream(ctx context.Context, req proto.Request, r *bufio.Reader, out io.Writer) bool {
	switch req.Op {
	case api.OpEventsWatch:
		return b.serveEventsWatch(ctx, req, r, out)
	case api.OpPolicyLogWatch:
		return b.servePolicyLogWatch(ctx, req, r, out)
	case api.OpLogsWatch:
		return b.serveSessionLogsWatch(ctx, req, r, out)
	}
	var target api.SessionStreamArgs
	if !b.decodeArgs(req, &target) {
		return false
	}
	if !validID(target.ID) {
		b.reply(req.ID, nil, UserError("not_found", "no session "+target.ID, "List sessions with ls."))
		return false
	}
	m, err := LoadManifest(target.ID)
	if err != nil {
		b.reply(req.ID, nil, UserError("not_found", "no session "+target.ID, "List sessions with ls."))
		return false
	}
	if !isWalled(m) {
		if req.Op == api.OpExec {
			b.reply(req.ID, nil, UserError("not_walled", m.Name+" has no sandbox wall", "Start a walled session with --wall process, or use ssh for an unwalled host."))
			return false
		}
		b.reply(req.ID, nil, UserError("bad_request", "streaming "+req.Op+" applies only to walled sessions", "Connect to an unwalled session directly."))
		return false
	}

	rootID := sandboxRootID(m)
	d := net.Dialer{Timeout: 3 * time.Second}
	supConn, err := d.DialContext(ctx, "unix", paths.Socket(rootID))
	if err != nil {
		if req.Op == api.OpSFTP && target.AllowStopped && WalledStoppedSFTP != nil {
			return b.serveStoppedSFTP(m, rootID, req.ID, r, out)
		}
		b.reply(req.ID, nil, UserError("sandbox_stopped",
			fmt.Sprintf("session %s is not running", m.Name),
			"Start or resume the session first."))
		return false
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = supConn.Close() })
	defer stopCancel()
	supR, resp, err := handshakeStreamSupervisor(supConn, req)
	if err != nil {
		_ = supConn.Close()
		b.reply(req.ID, nil, err)
		return false
	}
	if werr := b.w.WriteJSON(proto.TResponse, resp); werr != nil {
		_ = supConn.Close()
		b.failTransport()
		return true
	}
	if !resp.OK {
		_ = supConn.Close()
		return false
	}

	// Pass link frames between client and supervisor unchanged (spec 10.5).
	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		_, _ = io.Copy(supConn, r)
		if cw, ok := supConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, _ = io.Copy(out, supR)
	_ = supConn.Close()
	if c, ok := b.rawIn.(io.Closer); ok {
		if rd, ok := b.rawIn.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = rd.SetReadDeadline(time.Now())
		}
		_ = c.Close()
		<-relayDone
	}
	return true
}

func handshakeStreamSupervisor(supConn net.Conn, req proto.Request) (*bufio.Reader, proto.Response, error) {
	_ = supConn.SetDeadline(time.Now().Add(10 * time.Second))
	supW := proto.NewWriter(supConn)
	supR := bufio.NewReaderSize(supConn, 64<<10)
	if err := supW.WriteJSON(proto.THello, proto.Hello{
		Magic:    proto.Magic,
		Protocol: version.Protocol,
		Version:  version.Version,
		Role:     "bridge",
	}); err != nil {
		return nil, proto.Response{}, fmt.Errorf("write hello to supervisor: %w", err)
	}
	hf, err := proto.Read(supR)
	if err != nil || hf.Type != proto.THello {
		return nil, proto.Response{}, UserError("session_gone", "the session's supervisor did not answer", "Check the session status with ls.")
	}
	if err := supW.WriteJSON(proto.TRequest, req); err != nil {
		return nil, proto.Response{}, fmt.Errorf("forward %s to supervisor: %w", req.Op, err)
	}
	rf, err := proto.Read(supR)
	if err != nil || rf.Type != proto.TResponse {
		return nil, proto.Response{}, UserError("session_gone", "the session's supervisor closed before replying", "Check the session status with ls.")
	}
	var resp proto.Response
	if err := json.Unmarshal(rf.Payload, &resp); err != nil {
		return nil, proto.Response{}, fmt.Errorf("decode supervisor %s reply: %w", req.Op, err)
	}
	resp.ID = req.ID
	_ = supConn.SetDeadline(time.Time{})
	return supR, resp, nil
}

func (b *bridge) serveStoppedSFTP(m *Manifest, rootID string, reqID uint64, r *bufio.Reader, out io.Writer) bool {
	stoppedM := m
	if rootID != m.ID {
		rootM, err := LoadManifest(rootID)
		if err != nil {
			b.reply(reqID, nil, UserError("not_found", "no session "+rootID, "List sessions with ls."))
			return false
		}
		stoppedM = rootM
	}
	return WalledStoppedSFTP(stoppedM, reqID, r, out, func(resp proto.Response) error {
		return b.w.WriteJSON(proto.TResponse, resp)
	}, cancelReaderFunc(b.rawIn), cancelWriterFunc(out))
}

func cancelReaderFunc(v any) func() {
	c, ok := v.(io.Closer)
	if !ok {
		return nil
	}
	if f, isFile := v.(*os.File); isFile {
		if err := f.SetReadDeadline(time.Time{}); err != nil {
			return nil
		}
	}
	return func() {
		if rd, ok := v.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = rd.SetReadDeadline(time.Now())
		}
		_ = c.Close()
	}
}

func cancelWriterFunc(v any) func() {
	c, ok := v.(io.Closer)
	if !ok {
		return nil
	}
	if f, isFile := v.(*os.File); isFile {
		if err := f.SetWriteDeadline(time.Time{}); err != nil {
			return nil
		}
	}
	return func() {
		if wd, ok := v.(interface{ SetWriteDeadline(time.Time) error }); ok {
			_ = wd.SetWriteDeadline(time.Now())
		}
		_ = c.Close()
	}
}
