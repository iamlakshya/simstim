package client

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client/helpers"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

// ErrClosed is returned after the connection to the host is gone.
var ErrClosed = errors.New("the connection to the host closed")

// Conn is one bridge connection to a host: the helper's bridge, run over the
// host's transport (usually `ssh -T`), carrying framed requests, an attach
// stream and uploads.
type Conn struct {
	Host     Host
	Features []string

	proc   Proc
	hint   string
	w      *proto.Writer
	stdin  io.WriteCloser
	nextID atomic.Uint64

	mu      sync.Mutex
	pending map[uint64]chan proto.Response
	// uploading holds a token while an upload is on its way, from its first
	// frame to its answer (uploadTurn). mu guards the field.
	uploading      chan struct{}
	stream         chan proto.Frame // attach frames: Attached, Output, Ended, Error
	err            error
	wallProbed     bool
	wallProbes     []api.WallProbe
	hostArch       string
	verifiedImages map[string]string

	lastRecv atomic.Int64
	done     chan struct{}

	// RoundTrip's pings (roundtrip.go): those waiting for their pong, under
	// mu, and whether the bridge answers pings at all.
	timedPings    map[uint64]chan time.Time
	nextTimedPing atomic.Uint64
	noPong        atomic.Bool

	tr *connTrace // the debug trace (trace.go), or nil
}

// ErrNotInstalled means the host has no helper of this client's version.
var ErrNotInstalled = errors.New("the helper is not installed")

// Dial starts the bridge on the host and does the hello. For a saved host (one
// the user added, and so agreed to the helper on), a missing helper of this
// version is installed first: an upgrade never needs the user.
//
// A host that a provider made is asked for its state first, and started or
// resumed when it is stopped, unless ctx comes from WithoutWake.
func Dial(ctx context.Context, h Host, interactive bool) (*Conn, error) {
	st := storeFromContext(ctx)
	if !helpers.Embedded() {
		helpers.LoadCached(version.Version, st.CacheDir())
	}
	r, err := routeTo(ctx, h, interactive)
	if err != nil {
		return nil, err
	}
	c, err := dial(ctx, h, r)
	var ue *UserError
	if err != nil && h.Provider != nil && h.Provider.WakeOnAttach && wakeAllowed(ctx) && errors.As(err, &ue) && strings.HasPrefix(ue.Msg, "cannot reach") {
		// A stopped cloud host: start it through its provider script, then try again.
		if werr := wake(ctx, h); werr != nil {
			return nil, werr
		}
		c, err = dial(ctx, h, r)
	}
	var outdated helperOutdatedError
	isOutdated := errors.As(err, &outdated)
	if !errors.Is(err, ErrNotInstalled) && !isOutdated {
		return c, err
	}
	if !installAllowed(ctx) {
		if isOutdated {
			return nil, helperOutdatedUserError(h.Name, outdated.installed, brand.Name+" host upgrade "+ShellQuote(h.Name))
		}
		return nil, &UserError{
			Msg:  fmt.Sprintf("the %s helper is not installed on %s", brand.Name, h.Name),
			Hint: brand.Name + " host upgrade " + ShellQuote(h.Name),
			Code: "helper_missing",
		}
	}
	if _, ferr := st.FindHost(h.Name); ferr != nil {
		if isOutdated {
			return nil, helperOutdatedUserError(h.Name, outdated.installed, brand.Name+" host add "+ShellQuote(h.Name))
		}
		return nil, &UserError{Msg: fmt.Sprintf("the %s helper is not installed on %s", brand.Name, h.Name), Hint: brand.Name + " host add " + h.Name, Code: "helper_missing"}
	}
	p, perr := Probe(ctx, r.t)
	if perr != nil {
		return nil, perr
	}
	if !p.Installed {
		if ierr := Install(ctx, r.t, p); ierr != nil {
			return nil, ierr
		}
	}
	return dial(ctx, h, r)
}

func dial(ctx context.Context, h Host, rt route) (conn *Conn, err error) {
	started := time.Now()
	defer func() { recordDialFlight(h.Name, time.Since(started), err) }()
	idleExit := 0
	ka, _ := rt.t.(KeepAliver)
	if ka != nil {
		// This transport does not end the bridge when the client goes, so the
		// bridge ends itself when the pings stop.
		idleExit = int(BridgeIdleExit.Seconds())
	}
	remote := bridgeCommand(HelperVersion(), idleExit, helperDigests())
	// The bridge lives as long as the connection, not as long as this dial:
	// it keeps ctx's values but not its deadline.
	proc, err := rt.t.Start(context.WithoutCancel(ctx), remote)
	if err != nil {
		return nil, err
	}
	stdin := proc.Stdin()
	c := &Conn{Host: h, proc: proc, hint: rt.t.ReachHint(), stdin: stdin, w: proto.NewWriter(stdin),
		pending: map[uint64]chan proto.Response{}, stream: make(chan proto.Frame, 4096), done: make(chan struct{}),
		tr: newConnTrace(ctx)}
	r := bufio.NewReaderSize(proc.Stdout(), 256<<10)
	if err := c.w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client"}); err != nil {
		return nil, c.startError(err)
	}
	type res struct {
		f   proto.Frame
		err error
	}
	first := make(chan res, 1)
	go func() { f, err := proto.Read(r); first <- res{f, err} }()
	select {
	case <-ctx.Done():
		c.kill()
		return nil, ctx.Err()
	case x := <-first:
		if x.err != nil {
			return nil, c.startError(x.err)
		}
		if x.f.Type != proto.THello {
			c.kill()
			return nil, errors.New("unexpected first frame from host")
		}
		var hello proto.Hello
		if err := json.Unmarshal(x.f.Payload, &hello); err != nil {
			c.kill()
			return nil, fmt.Errorf("read the host's hello: %w", err)
		}
		if err := hello.Check(version.Protocol); err != nil {
			c.kill()
			return nil, &UserError{Msg: CleanLine(err.Error()), Hint: brand.Name + " host add " + h.Name + " (reinstalls the helper)", Code: "protocol"}
		}
		c.Features = hello.Features
	}
	c.lastRecv.Store(time.Now().UnixNano())
	go c.readLoop(r)
	c.startBridgeDebug(ctx)
	go func() {
		_ = proc.Wait()
		c.fail(ErrClosed)
	}()
	if ka != nil {
		go c.keepAlive(ka.KeepAlive())
	}
	if l, ok := rt.lc.(Leaser); ok {
		go keepLease(context.WithoutCancel(ctx), c, l, leasePeriod)
	}
	return c, nil
}

func (c *Conn) startError(err error) error {
	// Close stdin and give a process that already failed (such as the digest
	// check) a moment to flush stderr before killing it.
	_ = c.stdin.Close()
	waitCh := make(chan error, 1)
	go func() { waitCh <- c.proc.Wait() }()
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-timer.C:
		c.kill()
		waitErr = <-waitCh
	}
	raw := strings.TrimSpace(c.proc.Stderr())
	if strings.Contains(raw, helperDigestMismatchMarker) {
		return &UserError{
			Msg:  fmt.Sprintf("the %s helper on %s does not match this client's digest", brand.Name, c.Host.Name),
			Hint: brand.Name + " host upgrade " + ShellQuote(c.Host.Name) + " (reinstalls the helper)",
			Code: "digest_mismatch",
			Kind: KindFailed,
		}
	}
	if strings.Contains(raw, helperDigestNoToolMarker) {
		return &UserError{
			Msg:  fmt.Sprintf("cannot check the %s helper's SHA-256 on %s: neither sha256sum nor shasum is installed", brand.Name, c.Host.Name),
			Hint: "Install coreutils (sha256sum) on " + c.Host.Name + ", then try again.",
			Code: "digest_mismatch",
			Kind: KindFailed,
		}
	}
	if old, ok := parseHelperOutdatedMarker(raw); ok {
		return helperOutdatedError{installed: old}
	}
	if strings.Contains(raw, "No such file") || strings.Contains(raw, "not found") {
		return ErrNotInstalled
	}
	if raw == "" {
		return err
	}
	if errors.Is(waitErr, ErrUnreachable) {
		if ke := hostKeyChangedError(c.Host, raw); ke != nil {
			return ke
		}
		return &UserError{Msg: fmt.Sprintf("cannot reach %s: %s", c.Host.Name, tailStderr(raw)), Hint: c.hint, Code: "unreachable"}
	}
	return &UserError{Msg: fmt.Sprintf("the helper on %s did not start: %s", c.Host.Name, tailStderr(raw)), Hint: brand.Name + " host doctor " + c.Host.Name, Code: "helper_failed"}
}

func (c *Conn) readLoop(r *bufio.Reader) {
	for {
		f, err := proto.Read(r)
		if err != nil {
			c.fail(ErrClosed)
			return
		}
		c.lastRecv.Store(time.Now().UnixNano())
		switch f.Type {
		case proto.TResponse:
			var resp proto.Response
			if json.Unmarshal(f.Payload, &resp) == nil {
				c.mu.Lock()
				ch := c.pending[resp.ID]
				delete(c.pending, resp.ID)
				c.mu.Unlock()
				if ch != nil {
					ch <- resp
				}
			}
		case proto.TPong:
			c.pong(f.Payload)
		case proto.TAttached, proto.TOutput, proto.TSnapshot, proto.TEnded, proto.TError:
			if c.tr != nil && f.Type == proto.TOutput {
				c.tr.arrived(f.Payload)
			}
			select {
			case c.stream <- f:
			case <-c.done:
				return
			}
		default:
			// Other frames are not for this connection.
		}
	}
}

func (c *Conn) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return
	}
	c.err = err
	close(c.done)
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
}

func (c *Conn) kill() { c.proc.Kill() }

// Close ends the connection.
func (c *Conn) Close() {
	_ = c.stdin.Close()
	select {
	case <-c.done:
	case <-time.After(500 * time.Millisecond):
		c.kill()
	}
	c.fail(ErrClosed)
}

// Done is closed when the connection ends.
func (c *Conn) Done() <-chan struct{} { return c.done }

// LastRecv is when the last frame arrived.
func (c *Conn) LastRecv() time.Time { return time.Unix(0, c.lastRecv.Load()) }

// Ping sends a heartbeat. With the debug trace on, it is a timed ping.
func (c *Conn) Ping() error {
	if c.tr != nil {
		return c.w.Write(proto.TPing, c.tr.t.ping())
	}
	return c.w.Write(proto.TPing, nil)
}

// requestStage is called at stages of a request: "queued", once Call has
// looked at ctx and is about to wait for its turn to write, and "upload
// begin", "upload chunk" and "upload end", before each frame of an upload,
// and "upload sent", once its frames are out. Tests cancel there.
var requestStage = func(string) {}

// Call sends a request and decodes the result into out. Every request to
// the host goes through it, and none goes after ctx has ended: what asked
// for it has stopped, so the host must not act on it. It then returns
// ctx's error, and writes nothing: also when ctx ends while the request
// waits behind another frame (proto.Writer.WriteCtx).
func (c *Conn) Call(ctx context.Context, op string, args any, out any) (err error) {
	started := time.Now()
	defer func() { recordCallFlight(op, time.Since(started), err) }()
	id := c.nextID.Add(1)
	req := proto.Request{ID: id, Op: op}
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return fmt.Errorf("encode the %s request: %w", op, err)
		}
		req.Args = b
	}
	ch := make(chan proto.Response, 1)
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return c.err
	}
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return err
	}
	c.pending[id] = ch
	c.mu.Unlock()
	requestStage("queued")
	if err := c.w.WriteJSONCtx(ctx, proto.TRequest, req); err != nil {
		c.drop(id)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrClosed
	}
	select {
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return ctx.Err()
	case resp, ok := <-ch:
		if !ok {
			return ErrClosed
		}
		if !resp.OK {
			if resp.Error != nil {
				return hostErrorOn(c.Host.Name, resp.Error)
			}
			return errors.New("the host refused the request")
		}
		if out != nil && len(resp.Result) > 0 {
			if err := json.Unmarshal(resp.Result, out); err != nil {
				return fmt.Errorf("read the answer to %s: %w", op, err)
			}
		}
		return nil
	}
}

// Stream returns attach frames.
func (c *Conn) Stream() <-chan proto.Frame { return c.stream }

// Send writes a raw frame. With the debug trace on, it records each key.
func (c *Conn) Send(t proto.Type, p []byte) error {
	if c.tr != nil && t == proto.TInput {
		return c.tr.sendKey(c.w, p)
	}
	return c.w.Write(t, p)
}

// SendJSON writes a JSON frame.
func (c *Conn) SendJSON(t proto.Type, v any) error { return c.w.WriteJSON(t, v) }

// uploadTurn is the turn of whole uploads on c: the host takes one upload
// at a time from a connection, and drops an unfinished one when the next
// begins (host's bridge_upload.go).
func (c *Conn) uploadTurn() chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.uploading == nil {
		c.uploading = make(chan struct{}, 1)
	}
	return c.uploading
}

// drop forgets the request id, which will get no answer.
func (c *Conn) drop(id uint64) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

// Upload sends a file into a session's paste folder and returns its path
// on the host. As Call, it sends nothing after ctx has ended. A cancel in
// the middle stops before the next frame: the host never gets the end of
// the upload, and reclaims it. Uploads on c take turns, whole: one waits
// for the one before it, until ctx ends.
func (c *Conn) Upload(ctx context.Context, session, name string, data []byte) (string, error) {
	turn := c.uploadTurn()
	select {
	case turn <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	defer func() { <-turn }()
	id := c.nextID.Add(1)
	ch := make(chan proto.Response, 1)
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return "", c.err
	}
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return "", err
	}
	c.pending[id] = ch
	c.mu.Unlock()
	failed := func() (string, error) {
		c.drop(id)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", ErrClosed
	}
	requestStage("upload begin")
	if err := c.w.WriteJSONCtx(ctx, proto.TUploadBegin, proto.UploadBegin{ID: id, Session: session, Name: name, Size: int64(len(data))}); err != nil {
		return failed()
	}
	for off := 0; off < len(data); off += 256 << 10 {
		end := off + 256<<10
		if end > len(data) {
			end = len(data)
		}
		requestStage("upload chunk")
		if err := c.w.WriteCtx(ctx, proto.TUploadChunk, proto.EncodeChunk(id, data[off:end])); err != nil {
			return failed()
		}
	}
	sum := sha256.Sum256(data)
	requestStage("upload end")
	if err := c.w.WriteJSONCtx(ctx, proto.TUploadEnd, proto.UploadEnd{ID: id, SHA256: hex.EncodeToString(sum[:])}); err != nil {
		return failed()
	}
	requestStage("upload sent")
	select {
	case <-ctx.Done():
		c.drop(id) // its answer, if one comes, goes nowhere
		return "", ctx.Err()
	case resp, ok := <-ch:
		if !ok {
			return "", ErrClosed
		}
		if !resp.OK {
			if resp.Error != nil {
				return "", hostError(resp.Error)
			}
			return "", errors.New("upload failed")
		}
		var r proto.UploadResult
		if err := json.Unmarshal(resp.Result, &r); err != nil {
			return "", fmt.Errorf("read the answer to an upload: %w", err)
		}
		return r.Path, nil
	}
}
