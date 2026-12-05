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
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

// StoppedSFTPHandler serves one SFTP link stream inside a short-lived sandbox
// for a stopped or exited walled session (no agent, no network, no secrets).
type StoppedSFTPHandler func(m *Manifest, reqID uint64, r *bufio.Reader, out io.Writer, writeResp func(proto.Response) error, cancelRead, cancelWrite func()) bool

// BridgeOptions configures optional bridge dependencies supplied by callers
// such as cmd/host and hosttest without package-level globals.
type BridgeOptions struct {
	WalledStoppedSFTP StoppedSFTPHandler
}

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
		b.reply(req.ID, nil, noSessionErr(target.ID))
		return false
	}
	m, err := LoadManifest(target.ID)
	if err != nil {
		b.reply(req.ID, nil, noSessionErr(target.ID))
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
		if req.Op == api.OpSFTP && target.AllowStopped && b.walledStoppedSFTP != nil {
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
	if werr := b.writeJSON(proto.TResponse, resp); werr != nil {
		_ = supConn.Close()
		b.failTransport(werr)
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
	if interruptReader(b.rawIn) {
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
		return nil, proto.Response{}, UserError("session_gone", "the session's supervisor did not answer", "Check the session status with `"+brand.Name+" ls`.")
	}
	if err := supW.WriteJSON(proto.TRequest, req); err != nil {
		return nil, proto.Response{}, fmt.Errorf("forward %s to supervisor: %w", req.Op, err)
	}
	rf, err := proto.Read(supR)
	if err != nil || rf.Type != proto.TResponse {
		return nil, proto.Response{}, UserError("session_gone", "the session's supervisor closed before replying", "Check the session status with `"+brand.Name+" ls`.")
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
			b.reply(reqID, nil, noSessionErr(rootID))
			return false
		}
		stoppedM = rootM
	}
	return b.walledStoppedSFTP(stoppedM, reqID, r, out, func(resp proto.Response) error {
		return b.writeJSON(proto.TResponse, resp)
	}, cancelReaderFunc(b.rawIn), cancelWriterFunc(out))
}

// interruptReader wakes a blocked Read on r using read/full deadlines first
// and falling back to Close only for non-*os.File closers. It reports whether
// a blocked reader was woken so callers know whether waiting for it to finish
// is deadlock-free.
func interruptReader(r io.Reader) bool {
	if r == nil {
		return false
	}
	if rd, ok := r.(interface{ SetReadDeadline(time.Time) error }); ok {
		if rd.SetReadDeadline(time.Now()) == nil {
			return true
		}
	}
	if d, ok := r.(interface{ SetDeadline(time.Time) error }); ok {
		if d.SetDeadline(time.Now()) == nil {
			return true
		}
	}
	if _, isFile := r.(*os.File); isFile {
		// An *os.File whose deadline failed is not pollable; Close() will not
		// wake a blocked kernel read and must not close caller-owned stdio.
		return false
	}
	if c, ok := r.(io.Closer); ok {
		_ = c.Close()
		return true
	}
	return false
}

// interruptWriter wakes a blocked Write on w using write/full deadlines first
// and falling back to Close only for non-*os.File closers.
func interruptWriter(w io.Writer) bool {
	if w == nil {
		return false
	}
	if wd, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		if wd.SetWriteDeadline(time.Now()) == nil {
			return true
		}
	}
	if d, ok := w.(interface{ SetDeadline(time.Time) error }); ok {
		if d.SetDeadline(time.Now()) == nil {
			return true
		}
	}
	if _, isFile := w.(*os.File); isFile {
		return false
	}
	if c, ok := w.(io.Closer); ok {
		_ = c.Close()
		return true
	}
	return false
}

func canInterruptReader(r io.Reader) bool {
	if r == nil {
		return false
	}
	if f, isFile := r.(*os.File); isFile {
		return f.SetReadDeadline(time.Time{}) == nil
	}
	if _, ok := r.(interface{ SetReadDeadline(time.Time) error }); ok {
		return true
	}
	if _, ok := r.(interface{ SetDeadline(time.Time) error }); ok {
		return true
	}
	_, ok := r.(io.Closer)
	return ok
}

func canInterruptWriter(w io.Writer) bool {
	if w == nil {
		return false
	}
	if f, isFile := w.(*os.File); isFile {
		return f.SetWriteDeadline(time.Time{}) == nil
	}
	if _, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return true
	}
	if _, ok := w.(interface{ SetDeadline(time.Time) error }); ok {
		return true
	}
	_, ok := w.(io.Closer)
	return ok
}

func cancelReaderFunc(v any) func() {
	r, ok := v.(io.Reader)
	if !ok || !canInterruptReader(r) {
		return nil
	}
	return func() {
		_ = interruptReader(r)
	}
}

func cancelWriterFunc(v any) func() {
	w, ok := v.(io.Writer)
	if !ok || !canInterruptWriter(w) {
		return nil
	}
	return func() {
		_ = interruptWriter(w)
	}
}
