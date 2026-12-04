package client

import (
	"bufio"
	"context"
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
	"github.com/iamlakshya/simstim/internal/client/hostbinaries"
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
	Store    *Store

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
	leaseErr       error
	onLeaseErr     func(error)
	leaseErrCh     chan error

	lastRecv       atomic.Int64
	hostTrusted    atomic.Bool
	done           chan struct{}
	bgCtx          context.Context
	bgCancel       context.CancelFunc
	wg             sync.WaitGroup
	closeOnce      sync.Once
	closeStdinOnce sync.Once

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
	if !hostbinaries.Embedded() {
		hostbinaries.LoadCached(ctx, version.Version, st.CacheDir())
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
	// Buffer up to 4,096 attach frames so bursty PTY output cannot stall
	// readLoop and block RPC replies or keep-alive pongs sharing this bridge,
	// while keeping attach memory bounded.
	c := &Conn{Host: h, Store: explicitStoreFromContext(ctx), proc: proc, hint: rt.t.ReachHint(), stdin: stdin, w: proto.NewWriter(stdin),
		pending: map[uint64]chan proto.Response{}, stream: make(chan proto.Frame, 4096), done: make(chan struct{}),
		tr: newConnTrace(ctx)}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = stdin.Close()
		proc.Kill()
	})
	defer stopCancel()

	abortDial := func() {
		stopCancel()
		_ = stdin.Close()
		c.kill()
		_ = proc.Wait()
	}

	r := bufio.NewReaderSize(proc.Stdout(), 256<<10)
	if err := c.w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client"}); err != nil {
		stopCancel()
		if ctxErr := ctx.Err(); ctxErr != nil {
			abortDial()
			return nil, ctxErr
		}
		return nil, c.startError(ctx, err)
	}
	type res struct {
		f   proto.Frame
		err error
	}
	first := make(chan res, 1)
	go func() { f, err := proto.Read(r); first <- res{f, err} }()
	select {
	case <-ctx.Done():
		abortDial()
		<-first
		return nil, ctx.Err()
	case x := <-first:
		if x.err != nil {
			stopCancel()
			if ctxErr := ctx.Err(); ctxErr != nil {
				abortDial()
				return nil, ctxErr
			}
			return nil, c.startError(ctx, x.err)
		}
		if x.f.Type != proto.THello {
			abortDial()
			return nil, errors.New("unexpected first frame from host")
		}
		var hello proto.Hello
		if err := json.Unmarshal(x.f.Payload, &hello); err != nil {
			abortDial()
			return nil, fmt.Errorf("read the host's hello: %w", err)
		}
		if err := hello.Check(version.Protocol); err != nil {
			abortDial()
			return nil, &UserError{Msg: CleanLine(err.Error()), Hint: brand.Name + " host add " + h.Name + " (reinstalls the helper)", Code: "protocol"}
		}
		c.Features = hello.Features
	}
	stopCancel()
	bgCtx, bgCancel := context.WithCancel(context.WithoutCancel(ctx))
	c.bgCtx, c.bgCancel = bgCtx, bgCancel
	c.lastRecv.Store(time.Now().UnixNano())
	c.wg.Add(2)
	go func() {
		defer c.wg.Done()
		c.readLoop(r)
	}()
	go func() {
		defer c.wg.Done()
		_ = proc.Wait()
		c.fail(ErrClosed)
	}()
	c.startBridgeDebug(bgCtx)
	if ka != nil {
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			c.keepAlive(bgCtx, ka.KeepAlive())
		}()
	}
	if l, ok := rt.lc.(Leaser); ok {
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			keepLease(bgCtx, c, l, leasePeriod)
		}()
	}
	return c, nil
}

func (c *Conn) startError(ctx context.Context, err error) error {
	return classifyBridgeStartError(ctx, c.Host, c.proc, c.hint, err)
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
			if err := json.Unmarshal(f.Payload, &resp); err != nil {
				c.fail(fmt.Errorf("decode response frame: %w", err))
				return
			}
			c.mu.Lock()
			ch := c.pending[resp.ID]
			delete(c.pending, resp.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- resp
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
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	c.err = err
	if c.done != nil {
		close(c.done)
	}
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
	cancel := c.bgCancel
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (c *Conn) closedErr() error {
	c.mu.Lock()
	err := c.err
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return ErrClosed
}

func (c *Conn) closeStdin() {
	c.closeStdinOnce.Do(func() {
		if c.stdin != nil {
			_ = c.stdin.Close()
		}
	})
}

func (c *Conn) kill() {
	if c.proc != nil {
		c.proc.Kill()
	}
}

// abortWrite tears down a stalled transport immediately so blocked writes
// unblock and the attach loop observes Done.
func (c *Conn) abortWrite() {
	c.closeStdin()
	c.kill()
	c.fail(ErrClosed)
}

// Close ends the connection and waits for its owned goroutines and child
// process to finish.
func (c *Conn) Close() {
	c.closeOnce.Do(func() {
		if c.bgCancel != nil {
			c.bgCancel()
		}
		c.closeStdin()
		if c.done != nil {
			timer := time.NewTimer(500 * time.Millisecond)
			select {
			case <-c.done:
			case <-timer.C:
				c.kill()
			}
			timer.Stop()
		}
		c.fail(ErrClosed)
		waitDone := make(chan struct{})
		go func() {
			c.wg.Wait()
			close(waitDone)
		}()
		timer := time.NewTimer(500 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-waitDone:
		case <-timer.C:
			c.kill()
			<-waitDone
		}
	})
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
			return c.closedErr()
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

// HasFeature reports whether the host's helper offers a feature.
func (c *Conn) HasFeature(name string) bool {
	for _, f := range c.Features {
		if f == name {
			return true
		}
	}
	return false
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

// SendJSONCtx writes a JSON frame, aborting before the write starts if ctx ends.
func (c *Conn) SendJSONCtx(ctx context.Context, t proto.Type, v any) error {
	return c.w.WriteJSONCtx(ctx, t, v)
}

// drop forgets the request id, which will get no answer.
func (c *Conn) drop(id uint64) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}
