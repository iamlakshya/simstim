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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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
	stderrDrainGrace       = 250 * time.Millisecond
	nonCloserReadWait      = 100 * time.Millisecond
	fallbackUnwatchTimeout = 2 * time.Second
	cancelWriteTimeout     = 50 * time.Millisecond
	maxAbandonedCalls      = 64
	defaultMaxPendingCalls = 256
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
	// Child stderr drainage is decoupled through a bounded queue so a slow or
	// unread writer never blocks the child process.
	Stderr io.Writer

	// CloseStderr optionally interrupts or closes a blocking Stderr writer
	// during Client.Close when stderr mirroring does not drain within the
	// shutdown grace window. On Unix, pollable *os.File pipes and sockets are
	// duplicated onto an SDK-owned descriptor so shutdown joins stalled writes
	// without mutating caller deadlines or closing the caller's file; other
	// blocking writers (such as io.Pipe) need CloseStderr to join the mirror
	// goroutine on shutdown.
	CloseStderr func() error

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
	stderr       *stderrRelay
	maxLineBytes int
	onProgress   func(schema.APIProgressNotification)

	nextID atomic.Uint64

	callSem   chan struct{}
	writeCh   chan writeReq
	writeDone chan struct{}

	pendingMu      sync.Mutex
	pending        map[string]*pendingCall
	abandoned      map[string]func(json.RawMessage)
	abandonedOrder []string

	progMu              sync.Mutex
	progCond            *sync.Cond
	progReady           []*pendingCall
	progWorkers         int
	progIdle            int
	reentrantWorkers    int
	progPoolClosed      bool
	progWG              sync.WaitGroup
	progActiveCallbacks atomic.Int32
	globalProg          *pendingCall

	subMu sync.Mutex
	subs  map[string]*EventStream

	discMu     sync.Mutex
	discovered *schema.APIDiscoverResult

	cleanupMu     sync.Mutex
	cleanupClosed bool
	cleanupWG     sync.WaitGroup

	interruptInOnce  sync.Once
	inputInterrupted atomic.Bool
	closeOutOnce     sync.Once
	closeOutErr      error
	closeChOnce      sync.Once
	shutdownOnce     sync.Once
	closeOnce        sync.Once
	closedCh         chan struct{}
	readDone         chan struct{}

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
	if err := validateMaxLineBytes(opts.MaxLineBytes); err != nil {
		return nil, err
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
		if len(opts.Env) == 0 {
			cmd.Env = []string{}
		} else {
			cmd.Env = slices.Clone(opts.Env)
		}
	} else if len(opts.Env) > 0 {
		cmd.Env = append(os.Environ(), opts.Env...)
	}

	// Use explicit os.Pipe pairs rather than cmd.StdinPipe/cmd.StdoutPipe or a
	// custom cmd.Stderr writer so concurrent cmd.Wait never closes our pipes
	// prematurely and never blocks indefinitely behind an unread Options.Stderr.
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
	errR, errW, err := os.Pipe()
	if err != nil {
		procCancel()
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
		return nil, fmt.Errorf("sdk: open stderr pipe for %q: %w. Try: check process file descriptor limits", bin, err)
	}

	cmd.Stdin = inR
	cmd.Stdout = outW
	cmd.Stderr = errW

	if err := cmd.Start(); err != nil {
		procCancel()
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
		_ = errR.Close()
		_ = errW.Close()
		return nil, fmt.Errorf("sdk: start %q api --stdio: %w. Try: install %s on PATH or set Options.Binary", bin, err, brand.Name)
	}
	// Close the child's pipe ends in the parent so readLoop and stderrRelay
	// observe genuine io.EOF as soon as the child exits.
	_ = inR.Close()
	_ = outW.Close()
	_ = errW.Close()

	stderrRelay := startStderrRelay(errR, maxStderrTailBytes, opts.Stderr, opts.CloseStderr)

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
	c.stderr = stderrRelay
	go c.writeLoop()
	go c.readLoop(context.WithoutCancel(ctx))
	return c, nil
}

// NewStreamClient connects a Client to an existing newline-delimited JSON-RPC
// 2.0 stream pair (for example in-process io.Pipe streams or an ssh -T pipe).
func NewStreamClient(in io.Reader, out io.WriteCloser, opts StreamOptions) (*Client, error) {
	if in == nil || out == nil {
		return nil, errors.New("sdk: in and out streams are required. Try: pass a non-nil reader and WriteCloser")
	}
	if err := validateMaxLineBytes(opts.MaxLineBytes); err != nil {
		return nil, err
	}
	c := newClient(in, out, opts.CloseInput, opts.MaxLineBytes, opts.OnProgress)
	go c.writeLoop()
	go c.readLoop(context.Background())
	return c, nil
}

func validateMaxLineBytes(n int) error {
	if n < 0 {
		return fmt.Errorf("sdk: MaxLineBytes must be zero or positive, not %d. Try: omit MaxLineBytes or pass a positive byte limit", n)
	}
	if n >= math.MaxInt {
		return fmt.Errorf("sdk: MaxLineBytes %d is too large. Try: omit MaxLineBytes or pass a limit below %d", n, math.MaxInt)
	}
	return nil
}

func newClient(in io.Reader, out io.WriteCloser, closeInput func() error, maxLineBytes int, onProgress func(schema.APIProgressNotification)) *Client {
	if maxLineBytes <= 0 {
		maxLineBytes = DefaultMaxLineBytes
	}
	c := &Client{
		in:           in,
		out:          out,
		closeInput:   closeInput,
		maxLineBytes: maxLineBytes,
		onProgress:   onProgress,
		callSem:      make(chan struct{}, defaultMaxPendingCalls),
		writeCh:      make(chan writeReq),
		writeDone:    make(chan struct{}),
		pending:      make(map[string]*pendingCall),
		abandoned:    make(map[string]func(json.RawMessage)),
		subs:         make(map[string]*EventStream),
		closedCh:     make(chan struct{}),
		readDone:     make(chan struct{}),
	}
	c.progCond = sync.NewCond(&c.progMu)
	return c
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
			// If readLoop already exited (for example on an oversized or
			// malformed frame), close our stdout pipe end before waiting on
			// the child so a blocked stdout write gets EPIPE promptly.
			select {
			case <-c.readDone:
				_ = c.interruptInput()
			default:
			}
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
				_ = c.interruptInput()
				waitChanBounded(c.readDone, closeWaitTimeout)
			}
			_ = c.interruptInput()
		} else {
			interrupted := c.interruptInput()
			if interrupted {
				waitChanBounded(c.readDone, closeWaitTimeout)
			} else {
				waitChanBounded(c.readDone, nonCloserReadWait)
			}
		}

		c.closeAllStreams(c.transportError())
		c.closeProgressPool()
		c.cleanupMu.Lock()
		c.cleanupClosed = true
		c.cleanupMu.Unlock()
		waitGroupBounded(&c.cleanupWG, 200*time.Millisecond)

		if procErr != nil {
			closeErr = procErr
		} else if werr != nil {
			closeErr = werr
		}
	})
	return closeErr
}

func (c *Client) waitChild() error {
	defer func() {
		if c.procCancel != nil {
			c.procCancel()
		}
	}()
	timer := time.NewTimer(closeWaitTimeout)
	defer timer.Stop()
	var err error
	select {
	case err = <-c.waitCh:
	case <-timer.C:
		if c.procCancel != nil {
			c.procCancel()
		}
		c.stderr.interrupt()
		err = <-c.waitCh
	}
	c.stderr.finish(stderrDrainGrace)
	return formatChildExit(err, c.stderrTail())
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
