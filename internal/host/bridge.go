package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

var defaultBridgeErrorHint = "Retry the command, or check host health with `" + brand.Name + " host doctor`."

// bridgeAttachHandshakeTimeout bounds the holder hello/attach exchange before
// a live attach relay starts. Tests may shorten it.
var bridgeAttachHandshakeTimeout = 10 * time.Second

// maxBridgeConcurrentRequests bounds the number of non-streaming requests a
// single bridge serves at once. Tests may shorten it.
var maxBridgeConcurrentRequests = 32

type bridge struct {
	wmu     sync.Mutex
	w       *proto.Writer
	rawIn   io.Reader
	cancel  context.CancelFunc
	closing atomic.Bool
	terrMu  sync.Mutex
	terr    error
	reqSem  chan struct{}
	wg      sync.WaitGroup

	// log takes the bridge's debug lines, while its debug is on
	// (bridge_debug.go).
	log       *slog.Logger
	dbg       bridgeDebug
	bun       bundleFiles // what debug.collect listed (bridge_collect.go)
	transfers *runtimeTransferTracker

	// traced is true while the attach asked for a debug trace of its keys.
	// Only the loop in RunBridge uses it.
	traced bool

	mu     sync.Mutex
	holder net.Conn
	hw     *proto.Writer

	walledStoppedSFTP StoppedSFTPHandler

	// umu guards uploads, the uploads that have begun and not ended, the
	// files of each, and uploadsDone, whether the bridge takes no more
	// (bridge_upload.go). uploadsWG counts every tracked upload until its
	// disk cleanup or finalisation has finished.
	umu         sync.Mutex
	uploads     map[uint64]*upload
	uploadsDone bool
	uploadsWG   sync.WaitGroup
}

// RunBridge serves one client over in and out (the SSH channel's stdio).
func RunBridge(in io.Reader, out io.Writer) error {
	return RunBridgeWithOptions(in, out, BridgeOptions{})
}

// RunBridgeWithOptions serves one client over in and out with explicit bridge
// dependencies supplied by the caller.
func RunBridgeWithOptions(in io.Reader, out io.Writer, opts BridgeOptions) error {
	if s, ok := in.(interface{ stop() }); ok {
		defer s.stop()
	}
	in, out, cleanupStdio := prepareBridgeStdio(in, out)
	defer cleanupStdio()
	r := bufio.NewReaderSize(in, 256<<10)
	w := proto.NewWriter(out)
	f, err := proto.Read(r)
	if err != nil {
		return err
	}
	if f.Type != proto.THello {
		return errors.New("expected hello")
	}
	var hello proto.Hello
	if err := json.Unmarshal(f.Payload, &hello); err != nil {
		return fmt.Errorf("read the client's hello: %w", err)
	}
	if err := hello.Check(version.Protocol); err != nil {
		_ = w.WriteJSON(proto.TError, proto.Error{Code: "protocol", Message: err.Error(), Hint: "Update the client."})
		return err
	}
	if err := w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "bridge", Features: BridgeFeatures()}); err != nil {
		return err
	}
	lines := diag.NewLines()
	ctx, cancel := context.WithCancel(context.Background())
	capLimit := max(maxBridgeConcurrentRequests, 1)
	b := &bridge{
		w:                 w,
		rawIn:             unwrapInputReader(in),
		cancel:            cancel,
		reqSem:            make(chan struct{}, capLimit),
		log:               slog.New(lines),
		dbg:               bridgeDebug{lines: lines},
		transfers:         newRuntimeTransferTracker(),
		walledStoppedSFTP: opts.WalledStoppedSFTP,
		uploads:           map[uint64]*upload{},
	}
	liveBridges.Store(b, true)
	// Orderly shutdown: stop further replies on the closed connection, cancel
	// context-aware ops, close any attached holder socket, wait for context-
	// aware request and attach relay goroutines, then reclaim uploads and end
	// bridge debug recording. Non-context legacy ops (such as git worktree
	// creation in OpNew) stay tracked in liveRequests for EndBridge().
	defer func() {
		b.wmu.Lock()
		b.closing.Store(true)
		b.wmu.Unlock()
		cancel()
		b.closeHolder()
		b.wg.Wait()
		b.reclaimUploadsAt(true)
		b.clearBundle()
		b.stopDebug("end")
		liveBridges.Delete(b)
	}()
	callerErr := CheckCaller() // bridge_inside.go
	for {
		if b.closing.Load() || ctx.Err() != nil {
			return b.getTransportErr()
		}
		f, err := proto.Read(r)
		if err != nil {
			if terr := b.getTransportErr(); terr != nil {
				return terr
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if b.closing.Load() || ctx.Err() != nil {
			return b.getTransportErr()
		}
		if callerErr != nil && b.refuseInside(f, callerErr) {
			continue
		}
		if stop, serr := b.serveFrame(ctx, r, out, f); stop {
			return serr
		}
	}
}

func (b *bridge) serveFrame(ctx context.Context, r *bufio.Reader, out io.Writer, f proto.Frame) (stop bool, err error) {
	switch f.Type {
	case proto.TPing:
		if werr := b.writeFrame(proto.TPong, proto.Pong(f.Payload, diag.Now())); werr != nil {
			b.failTransport(werr)
			return true, werr
		}
	case proto.TRequest:
		if b.dispatchRequest(ctx, f.Payload, r, out) {
			return true, b.getTransportErr()
		}
	case proto.TAttach:
		b.dispatchAttach(ctx, f.Payload)
	case proto.TInput:
		if b.traced {
			// When the bridge read the key, for the holder's trace.
			b.forward(proto.Frame{Type: proto.TTrace, Payload: proto.EncodeTime(diag.Now())})
		}
		b.forward(f)
	case proto.TResize:
		b.forward(f)
	case proto.TDetach:
		b.note("detach", 0)
		b.forward(f)
		b.closeHolder()
	case proto.TUploadBegin:
		b.uploadBegin(ctx, f.Payload)
	case proto.TUploadChunk:
		b.uploadChunk(f.Payload)
	case proto.TUploadEnd:
		b.uploadEnd(f.Payload)
	default:
		// A client sends no other frame: drop it.
	}
	return false, nil
}

func (b *bridge) writeFrame(typ proto.Type, payload []byte) error {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	if b.closing.Load() {
		return io.ErrClosedPipe
	}
	return b.w.Write(typ, payload)
}

func (b *bridge) writeJSON(typ proto.Type, v any) error {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	if b.closing.Load() {
		return io.ErrClosedPipe
	}
	return b.w.WriteJSON(typ, v)
}

func (b *bridge) getTransportErr() error {
	b.terrMu.Lock()
	defer b.terrMu.Unlock()
	return b.terr
}

func (b *bridge) failTransport(err error) {
	if err != nil {
		b.terrMu.Lock()
		if b.terr == nil {
			b.terr = err
		}
		b.terrMu.Unlock()
	}
	b.wmu.Lock()
	b.closing.Store(true)
	b.wmu.Unlock()
	if b.cancel != nil {
		b.cancel()
	}
	b.closeHolder()
	interruptInputReader(b.rawIn)
}

func interruptInputReader(r io.Reader) {
	if r == nil {
		return
	}
	if rd, ok := r.(readDeadlineSetter); ok {
		_ = rd.SetReadDeadline(time.Now())
	}
	if c, ok := r.(io.Closer); ok {
		_ = c.Close()
	}
}

func (b *bridge) dispatchRequest(ctx context.Context, payload []byte, r *bufio.Reader, out io.Writer) bool {
	var req proto.Request
	if json.Unmarshal(payload, &req) != nil {
		return false
	}
	if isStreamingOp(req.Op) {
		return b.serveStream(ctx, req, r, out)
	}
	if b.reqSem != nil {
		select {
		case b.reqSem <- struct{}{}:
		default:
			b.reply(req.ID, nil, UserError("busy",
				"this bridge already has too many requests in flight",
				"Wait for in-flight requests to finish, then try again."))
			return false
		}
	}
	liveRequests.Add(1) // EndBridge waits for it
	trackInBridge := isContextBridgeOp(req.Op)
	if trackInBridge {
		b.wg.Add(1)
	}
	go func() {
		defer func() {
			if b.reqSem != nil {
				<-b.reqSem
			}
			if trackInBridge {
				b.wg.Done()
			}
			liveRequests.Add(-1)
		}()
		b.serve(ctx, req)
	}()
	return false
}

// isContextBridgeOp reports whether op observes ctx cancellation promptly so
// RunBridge can join it on disconnect without blocking EndBridge() teardown of
// non-context legacy git operations (such as OpNew).
func isContextBridgeOp(op string) bool {
	switch op {
	case api.OpSandboxPrepare, api.OpSandboxProbe, api.OpRuntimeFetch,
		api.OpImagePull, api.OpImageAgents, api.OpImageAgentsEnsure,
		api.OpDoctor, api.OpSetup, api.OpAgentsCheck, api.OpDoctorFix,
		api.OpAlertsTest, api.OpDebugCollect:
		return true
	default:
		return false
	}
}

func (b *bridge) reply(id uint64, v any, err error) {
	b.noteReply(id)
	if b.closing.Load() {
		return
	}
	resp := proto.Response{ID: id, OK: err == nil}
	if err != nil {
		var pe *proto.Error
		if errors.As(err, &pe) {
			cp := *pe
			if strings.TrimSpace(cp.Hint) == "" {
				cp.Hint = defaultBridgeErrorHint
			}
			resp.Error = &cp
		} else {
			resp.Error = &proto.Error{Code: "error", Message: err.Error(), Hint: defaultBridgeErrorHint}
		}
	} else if v != nil {
		raw, merr := json.Marshal(v)
		if merr != nil {
			resp.OK = false
			resp.Error = &proto.Error{
				Code:    "encode_error",
				Message: "cannot encode response: " + merr.Error(),
				Hint:    defaultBridgeErrorHint,
			}
		} else {
			resp.Result = raw
		}
	}
	werr := b.writeJSON(proto.TResponse, resp)
	if errors.Is(werr, proto.ErrFrameTooBig) {
		tooBig := proto.Response{
			ID: id,
			OK: false,
			Error: &proto.Error{
				Code:    "response_too_big",
				Message: fmt.Sprintf("response exceeds the %d MiB frame limit", proto.MaxFrame>>20),
				Hint:    "Narrow the query with --limit or --since, or use streaming follow mode.",
			},
		}
		werr = b.writeJSON(proto.TResponse, tooBig)
	}
	if werr != nil && !b.closing.Load() {
		b.failTransport(werr)
	}
}

func (b *bridge) handle(ctx context.Context, req proto.Request) {
	switch req.Op {
	case api.OpLs:
		v, err := List() //nolint:contextcheck // List uses bounded per-socket dial timeouts
		b.reply(req.ID, v, err)
	case api.OpNew:
		var a NewArgs
		if !b.decodeArgs(req, &a) {
			return
		}
		v, err := New(a) //nolint:contextcheck // New manages session startup with internal deadlines
		b.reply(req.ID, v, err)
	case api.OpDelete:
		b.handleDelete(req) //nolint:contextcheck // Delete manages bounded holder/launcher teardown
	case api.OpRename:
		var a api.RenameArgs
		if !b.decodeArgs(req, &a) {
			return
		}
		b.reply(req.ID, api.RenameResult{Name: a.Name}, Rename(a.ID, a.Name)) //nolint:contextcheck // Rename uses bounded socket checks
	case api.OpPeek:
		var a api.PeekArgs
		if !b.decodeArgs(req, &a) {
			return
		}
		b.forwardSimpleHolderOp(req.ID, a.ID, api.OpPeek, map[string]int{"bytes": a.Bytes}) //nolint:contextcheck // HolderRequest carries a 3s timeout
	case api.OpSend:
		var a api.SendArgs
		if !b.decodeArgs(req, &a) {
			return
		}
		b.forwardSimpleHolderOp(req.ID, a.ID, api.OpSend, map[string]any{"text": a.Text, "enter": a.Enter}) //nolint:contextcheck // HolderRequest carries a 3s timeout
	case api.OpPorts:
		var a api.PortsArgs
		if !b.decodeArgs(req, &a) {
			return
		}
		b.forwardSimpleHolderOp(req.ID, a.ID, api.OpPorts, nil) //nolint:contextcheck // HolderRequest carries a 3s timeout
	case api.OpFolders:
		var a api.FoldersArgs
		if !b.decodeOptionalArgs(req, &a) {
			return
		}
		b.reply(req.ID, Folders(a.Prefix, a.Limit), nil) //nolint:contextcheck // Folders uses bounded internal walks and socket checks
	case api.OpRestore:
		var a api.RestoreArgs
		if !b.decodeOptionalArgs(req, &a) {
			return
		}
		b.reply(req.ID, Restore(a.All), nil) //nolint:contextcheck // Restore manages bounded session starts
	case api.OpDoctor:
		b.reply(req.ID, DoctorContext(ctx), nil)
	case api.OpSetup:
		var a SetupArgs
		if !b.decodeOptionalArgs(req, &a) {
			return
		}
		b.reply(req.ID, SetupContext(ctx, a), nil)
	case api.OpAlertsGet, api.OpAlertsSet, api.OpAlertsTest, api.OpAlertsLog, api.OpAlertsOff:
		v, err := alertsRequest(ctx, req.Op, req.Args)
		b.reply(req.ID, v, err)
	default:
		if !b.handleMore(ctx, req) && !b.handleSandbox(ctx, req) && !b.handleDebug(ctx, req) && !b.handleImages(ctx, req) {
			b.reply(req.ID, nil, UserError("unknown_op", "unknown request "+req.Op, "Update the host helper."))
		}
	}
}

func (b *bridge) handleDelete(req proto.Request) {
	var a api.DeleteArgs
	if !b.decodeArgs(req, &a) {
		return
	}
	var (
		res DeleteResult
		err error
	)
	if a.Name != nil {
		res, err = DeleteNamed(a.ID, *a.Name)
	} else {
		res, err = Delete(a.ID)
	}
	b.reply(req.ID, res, err)
}

func (b *bridge) forwardSimpleHolderOp(reqID uint64, sessionID, op string, body any) {
	if !validID(sessionID) {
		b.reply(reqID, nil, UserError("not_found", "no session "+sessionID, "List sessions to find its ID."))
		return
	}
	res, err := HolderRequest(sessionID, op, body, 3*time.Second)
	if err != nil {
		b.reply(reqID, nil, err)
		return
	}
	b.reply(reqID, res, nil)
}

func safeName(n string) string {
	n = filepath.Base(n)
	var sb strings.Builder
	for _, r := range n {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			sb.WriteRune(r)
		default:
			sb.WriteRune('_')
		}
	}
	s := strings.TrimLeft(sb.String(), ".")
	if s == "" {
		s = "file"
	}
	if len(s) > 80 {
		s = s[len(s)-80:]
	}
	return s
}

func cleanOld(dir string, age time.Duration) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > age {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}
