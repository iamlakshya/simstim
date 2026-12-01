// Package sdk provides a v0 Go client over the experimental stdio JSON-RPC 2.0
// API (`api --stdio`, decisions 0066, 0068 and 0069).
//
// Nothing listens on a network port or Unix socket: Open spawns the client
// binary as a child process and speaks newline-delimited JSON-RPC 2.0 over its
// stdin and stdout pipes. Interactive terminal attach stays outside the API so
// attached terminal bytes remain untouched; use PeekSession, SendSession and
// WatchEvents from Go code, and launch attach in a real terminal when needed.
//
// This package is v0 (experimental) and may change before v1. The long-term
// compatibility contract lives in the versioned wire schemas under the top-level
// schema package. Call Discover or HasMethod to check capabilities rather than
// comparing version strings.
package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/schema"
)

const (
	// DefaultMaxLineBytes bounds a single inbound JSON-RPC message line (4 MiB),
	// matching the stdio server limit.
	DefaultMaxLineBytes = 4 << 20

	// DefaultEventBuffer is the default per-subscription buffer size for
	// WatchEvents streams.
	DefaultEventBuffer = 256

	maxStderrTailBytes     = 16 << 10
	closeWaitTimeout       = 5 * time.Second
	childPipeWaitDelay     = time.Second
	nonCloserReadWait      = 100 * time.Millisecond
	fallbackUnwatchTimeout = 2 * time.Second
	cancelWriteTimeout     = 50 * time.Millisecond
	maxAbandonedCalls      = 64
)

// Options configures Open when launching the client binary in `api --stdio`
// mode.
type Options struct {
	// Binary is the client executable to run. When empty, the SDK runs the
	// default client binary name from PATH.
	Binary string

	// Args are optional arguments placed before `api --stdio`.
	Args []string

	// Dir sets the child process's working directory when non-empty.
	Dir string

	// Env holds extra environment entries in "KEY=VALUE" form. Unless
	// ReplaceEnv is true, they are appended to os.Environ().
	Env []string

	// ReplaceEnv passes Env verbatim instead of extending os.Environ().
	ReplaceEnv bool

	// Stderr optionally mirrors the child process's stderr output. The SDK also
	// retains a bounded tail internally to include in unexpected-exit errors.
	Stderr io.Writer

	// OnProgress receives `api.progress` notifications for every request on
	// this client. Per-call OnProgress callbacks also fire when set. Callbacks
	// run asynchronously off the reader goroutine so they may safely issue
	// RPCs or call Close.
	OnProgress func(schema.APIProgressNotification)

	// MaxLineBytes caps one inbound JSON-RPC line. Zero uses
	// DefaultMaxLineBytes.
	MaxLineBytes int
}

// StreamOptions configures NewStreamClient over caller-supplied streams.
type StreamOptions struct {
	// OnProgress receives `api.progress` notifications for every request on
	// this client. Per-call OnProgress callbacks also fire when set. Callbacks
	// run asynchronously off the reader goroutine so they may safely issue
	// RPCs or call Close.
	OnProgress func(schema.APIProgressNotification)

	// MaxLineBytes caps one inbound JSON-RPC line. Zero uses
	// DefaultMaxLineBytes.
	MaxLineBytes int

	// CloseInput optionally interrupts or closes the in reader during
	// Client.Close when in does not implement io.Closer or SetReadDeadline.
	CloseInput func() error
}

// Client is a multiplexed v0 JSON-RPC 2.0 client for `api --stdio`.
// A Client is safe for concurrent use by multiple goroutines and must be closed
// with Close when finished.
type Client struct {
	in           io.Reader
	out          io.WriteCloser
	closeInput   func() error
	cmd          *exec.Cmd
	procCancel   context.CancelFunc
	waitCh       chan error
	waitDone     chan struct{}
	stderr       *tailBuffer
	maxLineBytes int
	onProgress   func(schema.APIProgressNotification)

	nextID atomic.Uint64

	writeCh   chan writeReq
	writeDone chan struct{}

	pendingMu      sync.Mutex
	pending        map[string]*pendingCall
	abandoned      map[string]func(json.RawMessage)
	abandonedOrder []string

	globalProgMu     sync.Mutex
	globalProgCh     chan schema.APIProgressNotification
	globalProgClosed bool

	subMu sync.Mutex
	subs  map[string]*EventStream

	discMu     sync.Mutex
	discovered *schema.APIDiscoverResult

	cleanupWG sync.WaitGroup

	shutdownOnce sync.Once
	closeOnce    sync.Once
	closedCh     chan struct{}
	readDone     chan struct{}

	errMu    sync.Mutex
	closeErr error
}

// Open spawns `<Binary> [Args...] api --stdio` and returns a connected Client.
// ctx bounds startup checks before the child launches; once Open returns, the
// child process lives until Close is called.
func Open(ctx context.Context, opts Options) (*Client, error) {
	if ctx == nil {
		return nil, errors.New("sdk: nil context. Try: pass context.Background() or a cancellable context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.MaxLineBytes < 0 {
		return nil, fmt.Errorf("sdk: MaxLineBytes must be zero or positive, not %d. Try: omit MaxLineBytes or pass a positive byte limit", opts.MaxLineBytes)
	}
	bin := strings.TrimSpace(opts.Binary)
	if bin == "" {
		bin = brand.Name
	}
	argv := make([]string, 0, len(opts.Args)+2)
	argv = append(argv, opts.Args...)
	argv = append(argv, "api", "--stdio")

	procCtx, procCancel := context.WithCancel(context.WithoutCancel(ctx))
	cmd := exec.CommandContext(procCtx, bin, argv...)
	cmd.WaitDelay = childPipeWaitDelay
	if opts.Dir != "" {
		cmd.Dir = opts.Dir
	}
	if opts.ReplaceEnv {
		cmd.Env = slices.Clone(opts.Env)
	} else if len(opts.Env) > 0 {
		cmd.Env = append(os.Environ(), opts.Env...)
	}

	// Use explicit os.Pipe pairs rather than cmd.StdinPipe/cmd.StdoutPipe so
	// concurrent cmd.Wait never closes our pipe ends out from under readLoop
	// or writeLoop before buffered output is drained.
	inR, inW, err := os.Pipe()
	if err != nil {
		procCancel()
		return nil, fmt.Errorf("sdk: open stdin pipe for %q: %w. Try: check process file descriptor limits", bin, err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		procCancel()
		_ = inR.Close()
		_ = inW.Close()
		return nil, fmt.Errorf("sdk: open stdout pipe for %q: %w. Try: check process file descriptor limits", bin, err)
	}

	stderrTail := newTailBuffer(maxStderrTailBytes, opts.Stderr)
	cmd.Stdin = inR
	cmd.Stdout = outW
	cmd.Stderr = stderrTail

	if err := cmd.Start(); err != nil {
		procCancel()
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
		return nil, fmt.Errorf("sdk: start %q api --stdio: %w. Try: install %s on PATH or set Options.Binary", bin, err, brand.Name)
	}
	// Close the child's pipe ends in the parent so readLoop observes genuine
	// io.EOF as soon as the child exits and closes outW.
	_ = inR.Close()
	_ = outW.Close()

	waitCh := make(chan error, 1)
	waitDone := make(chan struct{})
	go func() {
		waitCh <- cmd.Wait()
		close(waitDone)
	}()

	c := newClient(outR, inW, nil, opts.MaxLineBytes, opts.OnProgress)
	c.cmd = cmd
	c.procCancel = procCancel
	c.waitCh = waitCh
	c.waitDone = waitDone
	c.stderr = stderrTail
	go c.writeLoop()
	go c.readLoop()
	return c, nil
}

// NewStreamClient connects a Client to an existing newline-delimited JSON-RPC
// 2.0 stream pair (for example in-process io.Pipe streams or an ssh -T pipe).
func NewStreamClient(in io.Reader, out io.WriteCloser, opts StreamOptions) (*Client, error) {
	if in == nil || out == nil {
		return nil, errors.New("sdk: in and out streams are required. Try: pass a non-nil reader and WriteCloser")
	}
	if opts.MaxLineBytes < 0 {
		return nil, fmt.Errorf("sdk: MaxLineBytes must be zero or positive, not %d. Try: omit MaxLineBytes or pass a positive byte limit", opts.MaxLineBytes)
	}
	c := newClient(in, out, opts.CloseInput, opts.MaxLineBytes, opts.OnProgress)
	go c.writeLoop()
	go c.readLoop()
	return c, nil
}

func newClient(in io.Reader, out io.WriteCloser, closeInput func() error, maxLineBytes int, onProgress func(schema.APIProgressNotification)) *Client {
	if maxLineBytes <= 0 {
		maxLineBytes = DefaultMaxLineBytes
	}
	return &Client{
		in:           in,
		out:          out,
		closeInput:   closeInput,
		maxLineBytes: maxLineBytes,
		onProgress:   onProgress,
		writeCh:      make(chan writeReq),
		writeDone:    make(chan struct{}),
		pending:      make(map[string]*pendingCall),
		abandoned:    make(map[string]func(json.RawMessage)),
		subs:         make(map[string]*EventStream),
		closedCh:     make(chan struct{}),
		readDone:     make(chan struct{}),
	}
}

// Close shuts down the stdio stream, stops any active event subscriptions,
// waits for the reader goroutine and child process to exit, and releases all
// resources. Close is safe to call more than once and from inside OnProgress.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	var closeErr error
	c.closeOnce.Do(func() {
		c.setCloseErr(ErrClosed)
		werr := c.shutdownOutput()

		var procErr error
		if c.cmd != nil {
			procErr = c.waitChild()
			// Wait for readLoop to drain remaining stdout bytes up to EOF
			// before closing our read end of the pipe. If a grandchild
			// inherited stdout and kept it open, close c.in after a short
			// grace window so Close never blocks forever.
			drainTimer := time.NewTimer(500 * time.Millisecond)
			select {
			case <-c.readDone:
				drainTimer.Stop()
			case <-drainTimer.C:
				if closer, ok := c.in.(io.Closer); ok {
					_ = closer.Close()
				}
				waitChanBounded(c.readDone, closeWaitTimeout)
			}
			if closer, ok := c.in.(io.Closer); ok {
				_ = closer.Close()
			}
		} else {
			interrupted := c.interruptInput()
			if interrupted {
				waitChanBounded(c.readDone, closeWaitTimeout)
			} else {
				waitChanBounded(c.readDone, nonCloserReadWait)
			}
		}

		c.closeAllStreams(nil)
		c.closeGlobalProgress()
		waitGroupBounded(&c.cleanupWG, 200*time.Millisecond)

		if procErr != nil {
			closeErr = procErr
		} else if werr != nil {
			closeErr = werr
		}
	})
	return closeErr
}

func (c *Client) interruptInput() bool {
	interrupted := false
	if c.closeInput != nil {
		_ = c.closeInput()
		interrupted = true
	}
	if d, ok := c.in.(interface{ SetReadDeadline(time.Time) error }); ok {
		if d.SetReadDeadline(time.Now()) == nil {
			interrupted = true
		}
	}
	if closer, ok := c.in.(io.Closer); ok {
		_ = closer.Close()
		interrupted = true
	}
	return interrupted
}

func (c *Client) shutdownOutput() error {
	var werr error
	c.shutdownOnce.Do(func() {
		close(c.closedCh)
		idleTimer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-c.writeDone:
			idleTimer.Stop()
		case <-idleTimer.C:
			if d, ok := c.out.(interface{ SetWriteDeadline(time.Time) error }); ok {
				_ = d.SetWriteDeadline(time.Now())
			}
		}
		err := c.out.Close()
		if err != nil && !errors.Is(err, os.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			werr = fmt.Errorf("sdk: close api --stdio stdin: %w. Try: inspect whether the child process exited early", err)
		}
		waitChanBounded(c.writeDone, 200*time.Millisecond)
	})
	return werr
}

func (c *Client) waitChild() error {
	defer func() {
		if c.procCancel != nil {
			c.procCancel()
		}
	}()
	timer := time.NewTimer(closeWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-c.waitCh:
		return formatChildExit(err, c.stderrTail())
	case <-timer.C:
		if c.procCancel != nil {
			c.procCancel()
		}
		err := <-c.waitCh
		return formatChildExit(err, c.stderrTail())
	}
}

func formatChildExit(err error, stderrTail string) error {
	if err == nil {
		return nil
	}
	if stderrTail != "" {
		return fmt.Errorf("sdk: api --stdio exited with %w (%s). Try: check the stderr message and client installation", err, stderrTail)
	}
	return fmt.Errorf("sdk: api --stdio exited with %w. Try: pass Options.Stderr to inspect diagnostic output", err)
}

func (c *Client) stderrTail() string {
	if c.stderr == nil {
		return ""
	}
	return strings.TrimSpace(c.stderr.String())
}

func (c *Client) setCloseErr(err error) {
	if err == nil {
		return
	}
	c.errMu.Lock()
	if c.closeErr == nil {
		c.closeErr = err
	}
	c.errMu.Unlock()
}

func (c *Client) transportError() error {
	c.errMu.Lock()
	err := c.closeErr
	c.errMu.Unlock()
	if err != nil {
		return err
	}
	return ErrClosed
}

func (c *Client) isClosed() bool {
	select {
	case <-c.closedCh:
		return true
	default:
		return false
	}
}

func waitChanBounded(ch <-chan struct{}, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
	}
}

func waitGroupBounded(wg *sync.WaitGroup, d time.Duration) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	waitChanBounded(done, d)
}

// tailBuffer keeps at most max bytes of the most recent stderr output while
// optionally mirroring every write to dst.
type tailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
	dst io.Writer
}

func newTailBuffer(maxBytes int, dst io.Writer) *tailBuffer {
	return &tailBuffer{max: maxBytes, dst: dst}
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	if t.max > 0 {
		if len(p) >= t.max {
			t.buf = append(t.buf[:0], p[len(p)-t.max:]...)
		} else {
			if overflow := len(t.buf) + len(p) - t.max; overflow > 0 {
				copy(t.buf, t.buf[overflow:])
				t.buf = t.buf[:len(t.buf)-overflow]
			}
			t.buf = append(t.buf, p...)
		}
	}
	dst := t.dst
	t.mu.Unlock()
	if dst != nil {
		_, _ = dst.Write(p)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(bytes.TrimSpace(t.buf))
}
