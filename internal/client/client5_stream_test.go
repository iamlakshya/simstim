package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestRemoteExecStreamCloseUnblocksUnreadPipesAndJoinsBeforeWait(t *testing.T) {
	t.Parallel()
	outR, outW := io.Pipe()
	inR, inW := io.Pipe()
	defer inR.Close()
	defer inW.Close()

	var (
		waitCalls  atomic.Int32
		stopCalls  atomic.Int32
		waitSawEnd atomic.Bool
	)
	waitSawEnd.Store(true)
	pw := proto.NewWriter(outW)
	var es *remoteExecStream
	es = newRemoteExecStream(
		bufio.NewReader(outR),
		proto.NewWriter(inW),
		func() {
			stopCalls.Add(1)
			_ = outW.Close()
		},
		func() error {
			waitCalls.Add(1)
			select {
			case <-es.done:
			default:
				waitSawEnd.Store(false)
			}
			return nil
		},
	)

	// Write a stdout frame while nobody reads es.Stdout(), blocking readLoop on outW.Write.
	payload := append([]byte{1}, bytes.Repeat([]byte("x"), 64)...)
	wrote := make(chan error, 1)
	go func() {
		wrote <- pw.Write(proto.TOutput, payload)
	}()
	if err := <-wrote; err != nil {
		t.Fatalf("write TOutput frame: %v", err)
	}
	// Give readLoop a moment to enter outW.Write on the unbuffered pipe.
	time.Sleep(20 * time.Millisecond)

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	start := time.Now()
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- es.Close()
		}()
	}
	wg.Wait()
	close(errs)

	if time.Since(start) > 2*time.Second {
		t.Fatalf("Close hung for %v", time.Since(start))
	}
	for err := range errs {
		if err != nil {
			t.Fatalf("Close error: %v", err)
		}
	}
	if stopCalls.Load() != 1 || waitCalls.Load() != 1 {
		t.Fatalf("stopCalls=%d waitCalls=%d, want 1 and 1", stopCalls.Load(), waitCalls.Load())
	}
	if !waitSawEnd.Load() {
		t.Fatal("waitTransport ran before readLoop exited (es.done was not closed)")
	}
	// es.done is guaranteed closed before waitTransport ran (select must not block).
	select {
	case <-es.done:
	default:
		t.Fatal("readLoop did not exit before Close returned")
	}
}

func TestSessionSSHBackendDialPortCancelsAndCapsLine(t *testing.T) {
	t.Parallel()

	t.Run("cancels", func(t *testing.T) {
		t.Parallel()
		_ = HelperVersion()
		proc := newBlockingStageProc()
		started := make(chan struct{})
		b := &SessionSSHBackend{
			Host:      Host{Name: "box"},
			SessionID: "abcd2345",
			Transport: &blockingStageTransport{proc: proc, started: started},
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			<-started
			cancel()
		}()
		start := time.Now()
		_, err := b.DialPort(ctx, "127.0.0.1", 8080)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("DialPort err = %v, want context.Canceled", err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("DialPort cancel took too long: %v", time.Since(start))
		}
		if !proc.killed.Load() || !proc.waited.Load() {
			t.Fatalf("proc not terminated and joined: killed=%v waited=%v", proc.killed.Load(), proc.waited.Load())
		}
	})

	t.Run("oversized_line", func(t *testing.T) {
		t.Parallel()
		proc := newBlockingStageProc()
		go func() {
			chunk := bytes.Repeat([]byte("a"), 8<<10)
			for range 16 {
				if _, err := proc.stdoutW.Write(chunk); err != nil {
					return
				}
			}
		}()
		b := &SessionSSHBackend{
			Host:      Host{Name: "box"},
			SessionID: "abcd2345",
			Transport: &blockingStageTransport{proc: proc},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := b.DialPort(ctx, "127.0.0.1", 8080)
		if !errors.Is(err, errDialPortReplyTooLarge) {
			t.Fatalf("DialPort err = %v, want %v", err, errDialPortReplyTooLarge)
		}
		if !proc.killed.Load() || !proc.waited.Load() {
			t.Fatalf("proc not terminated and joined: killed=%v waited=%v", proc.killed.Load(), proc.waited.Load())
		}
	})
}

func TestSessionSSHBackendStartExecCancelsAndUnexpectedFrame(t *testing.T) {
	t.Parallel()

	t.Run("cancels", func(t *testing.T) {
		t.Parallel()
		_ = HelperVersion()
		proc := newBlockingStageProc()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			r := bufio.NewReader(proc.stdinR)
			_, _ = proto.Read(r)
			cancel()
			_, _ = io.Copy(io.Discard, r)
		}()
		b := &SessionSSHBackend{
			Host:      Host{Name: "box"},
			SessionID: "abcd2345",
			Transport: &blockingStageTransport{proc: proc},
		}
		start := time.Now()
		_, err := b.StartExec(ctx, api.SSHExecArgs{Command: "echo hi"})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("StartExec err = %v, want context.Canceled", err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("StartExec cancel took too long: %v", time.Since(start))
		}
		if !proc.killed.Load() || !proc.waited.Load() {
			t.Fatalf("proc not terminated and joined: killed=%v waited=%v", proc.killed.Load(), proc.waited.Load())
		}
	})

	t.Run("unexpected_frame", func(t *testing.T) {
		t.Parallel()
		proc := newBlockingStageProc()
		go func() {
			r := bufio.NewReader(proc.stdinR)
			_, _ = proto.Read(r)
			w := proto.NewWriter(proc.stdoutW)
			_ = w.WriteJSON(proto.TEvent, map[string]string{"kind": "wrong"})
		}()
		b := &SessionSSHBackend{
			Host:      Host{Name: "box"},
			SessionID: "abcd2345",
			Transport: &blockingStageTransport{proc: proc},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := b.StartExec(ctx, api.SSHExecArgs{Command: "echo hi"})
		if err == nil {
			t.Fatal("StartExec succeeded on unexpected frame, want error")
		}
		if strings.Contains(err.Error(), "%!w") {
			t.Fatalf("StartExec err contains broken %%!w formatting: %v", err)
		}
		if !proc.killed.Load() || !proc.waited.Load() {
			t.Fatalf("proc not terminated and joined: killed=%v waited=%v", proc.killed.Load(), proc.waited.Load())
		}
	})

	t.Run("structured_host_error_preserved", func(t *testing.T) {
		t.Parallel()
		proc := newBlockingStageProc()
		go func() {
			r := bufio.NewReader(proc.stdinR)
			_, _ = proto.Read(r)
			w := proto.NewWriter(proc.stdoutW)
			_ = w.WriteJSON(proto.TResponse, proto.Response{
				ID: 1,
				OK: false,
				Error: &proto.Error{
					Code:    "not_found",
					Message: "no session abcd2345",
					Hint:    "Check the session ID with ls and try again.",
					Data:    json.RawMessage(`{"id":"abcd2345"}`),
				},
			})
		}()
		b := &SessionSSHBackend{
			Host:      Host{Name: "box"},
			SessionID: "abcd2345",
			Transport: &blockingStageTransport{proc: proc},
		}
		_, err := b.StartExec(context.Background(), api.SSHExecArgs{Command: "echo hi"})
		var ue *UserError
		if !errors.As(err, &ue) {
			t.Fatalf("StartExec err = %T (%v), want *UserError", err, err)
		}
		if ue.Code != "not_found" || ue.Kind != KindNotFound || ue.Hint != "Check the session ID with ls and try again." || string(ue.Data) != `{"id":"abcd2345"}` {
			t.Fatalf("StartExec UserError = %+v, want preserved not_found/KindNotFound/hint/data", ue)
		}
	})

	t.Run("terror_frame_surfaces_even_before_zero_ended", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name     string
			trailing func(*bytes.Buffer) io.Reader
		}{
			{
				name: "before_zero_ended",
				trailing: func(buf *bytes.Buffer) io.Reader {
					if err := proto.NewWriter(buf).WriteJSON(proto.TEnded, proto.Ended{ExitCode: 0}); err != nil {
						t.Fatal(err)
					}
					return buf
				},
			},
			{
				name: "before_eof",
				trailing: func(buf *bytes.Buffer) io.Reader {
					return buf
				},
			},
			{
				name: "before_transport_read_error",
				trailing: func(buf *bytes.Buffer) io.Reader {
					return io.MultiReader(buf, errAfterReader{err: errors.New("connection reset by peer")})
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				var buf bytes.Buffer
				w := proto.NewWriter(&buf)
				if err := w.WriteJSON(proto.TError, proto.Error{
					Code:    "input_overflow",
					Message: "stdin exceeded limit",
					Hint:    "Send smaller input.",
					Data:    json.RawMessage(`{"limit":1024}`),
				}); err != nil {
					t.Fatal(err)
				}
				es := newRemoteExecStream(bufio.NewReader(tc.trailing(&buf)), proto.NewWriter(io.Discard), nil, nil)
				code, err := es.Wait()
				var ue *UserError
				if code == 0 || !errors.As(err, &ue) || ue.Code != "input_overflow" || ue.Hint != "Send smaller input." || string(ue.Data) != `{"limit":1024}` {
					t.Fatalf("Wait() = (%d, %v), want non-zero exit and preserved UserError input_overflow", code, err)
				}
			})
		}
	})
}

type errAfterReader struct{ err error }

func (r errAfterReader) Read([]byte) (int, error) { return 0, r.err }

func TestOpenSessionSFTPOnOptsCancelsHandshake(t *testing.T) {
	t.Parallel()
	_ = HelperVersion()
	proc := newBlockingStageProc()
	tr := &blockingStageTransport{proc: proc}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Simulate the bridge completing hello + sftp response and opening a link.KindSFTP
	// stream that stalls on the SFTP SSH_FXP_INIT handshake.
	go func() {
		r := bufio.NewReader(proc.stdinR)
		w := proto.NewWriter(proc.stdoutW)
		if _, err := proto.Read(r); err != nil {
			return
		}
		_ = w.WriteJSON(proto.THello, proto.Hello{
			Magic:    proto.Magic,
			Protocol: version.Protocol,
			Version:  version.Version,
			Role:     "host",
		})
		rf, err := proto.Read(r)
		if err != nil {
			return
		}
		var req proto.Request
		_ = json.Unmarshal(rf.Payload, &req)
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})

		// Hand over to link server side and open an SFTP stream that never replies.
		sconn := &pipeHalfConn{r: r, w: proc.stdoutW}
		lnk := link.New(sconn, link.Supervisor, link.Options{
			Opener:               link.BridgeOpener(),
			AllowVersionMismatch: true,
			MaxSupervisorStreams: 4,
			MaxGuestStreams:      1,
		})
		defer lnk.Close()
		st, err := lnk.Open(context.Background(), link.KindSFTP, nil)
		if err != nil {
			return
		}
		defer st.Close()
		var one [1]byte
		_, _ = st.Read(one[:])
		cancel()
		_, _ = io.Copy(io.Discard, st)
	}()

	start := time.Now()
	_, _, err := openSessionSFTPOnOpts(ctx, tr, Host{Name: "box"}, &Session{ID: "abcd2345", Wall: &api.WallInfo{Level: "container"}}, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("openSessionSFTPOnOpts err = %v, want context.Canceled", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("openSessionSFTPOnOpts cancel hung for %v", time.Since(start))
	}
}

type pipeHalfConn struct {
	r io.Reader
	w io.WriteCloser
}

func (p *pipeHalfConn) Read(b []byte) (int, error)       { return p.r.Read(b) }
func (p *pipeHalfConn) Write(b []byte) (int, error)      { return p.w.Write(b) }
func (p *pipeHalfConn) Close() error                     { return p.w.Close() }
func (p *pipeHalfConn) LocalAddr() net.Addr              { return pipeAddr("srv") }
func (p *pipeHalfConn) RemoteAddr() net.Addr             { return pipeAddr("cli") }
func (p *pipeHalfConn) SetDeadline(time.Time) error      { return nil }
func (p *pipeHalfConn) SetReadDeadline(time.Time) error  { return nil }
func (p *pipeHalfConn) SetWriteDeadline(time.Time) error { return nil }

func TestRoundTripContextCancelOnContentionAndWedgedWrite(t *testing.T) {
	t.Parallel()

	t.Run("writer_turn_contention_keeps_conn_healthy", func(t *testing.T) {
		t.Parallel()
		// Build a bridge whose pipe read can be paused while another frame holds c.w's turn.
		var b fakeBridge
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		releaseReader := make(chan struct{})
		c := &Conn{
			Host:    Host{Name: "box"},
			stdin:   inW,
			w:       proto.NewWriter(inW),
			pending: map[uint64]chan proto.Response{},
			stream:  make(chan proto.Frame, 16),
			done:    make(chan struct{}),
		}
		go func() {
			defer outW.Close()
			<-releaseReader
			r, w := bufio.NewReader(inR), proto.NewWriter(outW)
			for {
				f, err := proto.Read(r)
				if err != nil {
					return
				}
				if f.Type == proto.TPing {
					b.pings.Add(1)
					_ = w.Write(proto.TPong, proto.Pong(f.Payload, diag.Now()))
				}
			}
		}()
		go c.readLoop(bufio.NewReader(outR))
		t.Cleanup(func() {
			_ = inW.Close()
			<-c.done
		})

		// Occupy c.w's turn with a blocked write to the unbuffered pipe.
		holderDone := make(chan error, 1)
		go func() {
			holderDone <- c.w.Write(proto.TPing, proto.EncodePing(1))
		}()
		time.Sleep(15 * time.Millisecond)

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := c.RoundTrip(ctx)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("RoundTrip err = %v, want context.DeadlineExceeded", err)
		}
		if time.Since(start) > time.Second {
			t.Fatalf("RoundTrip took too long to cancel on contention: %v", time.Since(start))
		}

		// Now unblock the bridge reader; the connection must still be healthy.
		close(releaseReader)
		if err := <-holderDone; err != nil {
			t.Fatalf("holder write failed (conn was killed on contention): %v", err)
		}
		roundTrip(t, c)
	})

	t.Run("wedged_transport_write_aborts_and_returns", func(t *testing.T) {
		t.Parallel()
		proc := newBlockingStageProc() // Nobody reads proc.stdinR -> write wedges until Close/Kill.
		c := &Conn{
			Host:    Host{Name: "box"},
			proc:    proc,
			stdin:   proc.Stdin(),
			w:       proto.NewWriter(proc.Stdin()),
			pending: map[uint64]chan proto.Response{},
			stream:  make(chan proto.Frame, 16),
			done:    make(chan struct{}),
		}
		go c.readLoop(bufio.NewReader(proc.Stdout()))
		t.Cleanup(func() {
			proc.Kill()
			<-c.done
		})

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := c.RoundTrip(ctx)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("RoundTrip err = %v, want context.DeadlineExceeded", err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("RoundTrip wedged write took too long: %v", time.Since(start))
		}
		if !proc.killed.Load() {
			t.Fatal("expected wedged RoundTrip write to abort transport")
		}
	})
}

func TestWaitSessionDrainsBufferedEventBeforeStreamError(t *testing.T) {
	oldWatch := watchWaitEvents
	oldFetch := fetchWaitSession
	t.Cleanup(func() {
		watchWaitEvents = oldWatch
		fetchWaitSession = oldFetch
	})

	var calls atomic.Int32
	fetchWaitSession = func(_ context.Context, _ *Conn, id string) (Session, bool, error) {
		if calls.Add(1) == 1 {
			return Session{ID: id, Alive: true, State: "working"}, true, nil
		}
		return Session{ID: id, Alive: false, State: "ended"}, true, nil
	}
	watchWaitEvents = func(_ context.Context, _ Host, _ api.EventsWatchArgs, onReady func(), onEvent func(api.WatchEvent) error) error {
		onReady()
		_ = onEvent(api.WatchEvent{Event: api.EventEnded, Session: "abcd2345"})
		return ErrClosed
	}

	conn := &Conn{Features: []string{api.FeatureEvents}}
	got, err := WaitSession(context.Background(), Host{Name: "box"}, conn, "abcd2345", WaitOptions{
		Target:  WaitEnded,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("WaitSession err = %v, want nil (buffered ended event drained before ErrClosed)", err)
	}
	if got.State != "ended" || got.Alive {
		t.Fatalf("WaitSession got %+v, want ended session", got)
	}
}

func TestWaitTargetsReturnsFreshCopy(t *testing.T) {
	t.Parallel()
	a := WaitTargets()
	if len(a) == 0 {
		t.Fatal("WaitTargets returned empty slice")
	}
	orig := a[0]
	a[0] = "mutated"
	b := WaitTargets()
	if b[0] != orig {
		t.Fatalf("WaitTargets mutated global slice: got %q, want %q", b[0], orig)
	}
}

func TestWatchResizeStopIsIdempotentAndJoins(t *testing.T) {
	t.Parallel()
	_, stop := watchResize(nil)
	stop()
	stop()
}

type lifeAwareFailTransport struct {
	failWrite bool
	sawCancel atomic.Bool
}

type lifeAwareFailProc struct {
	lifeCtx   context.Context
	sawCancel *atomic.Bool
	stdin     io.WriteCloser
	stdout    io.Reader
}

func (p *lifeAwareFailProc) Stdin() io.WriteCloser { return p.stdin }
func (p *lifeAwareFailProc) Stdout() io.Reader     { return p.stdout }
func (p *lifeAwareFailProc) Kill()                 {}
func (p *lifeAwareFailProc) Stderr() string        { return "ssh: connect to host box: Connection refused\n" }
func (p *lifeAwareFailProc) Wait() error {
	if p.lifeCtx.Err() != nil {
		p.sawCancel.Store(true)
		return errors.New("signal: killed")
	}
	return ErrUnreachable
}

type errWriteCloser struct{}

func (errWriteCloser) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func (errWriteCloser) Close() error              { return nil }

func (t *lifeAwareFailTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("unused")
}

func (t *lifeAwareFailTransport) Start(ctx context.Context, _ string) (Proc, error) {
	var in io.WriteCloser = errWriteCloser{}
	if !t.failWrite {
		in = nopWriteCloser{}
	}
	return &lifeAwareFailProc{
		lifeCtx:   ctx,
		sawCancel: &t.sawCancel,
		stdin:     in,
		stdout:    bytes.NewReader(nil),
	}, nil
}

func (t *lifeAwareFailTransport) ReachHint() string { return "check ssh box" }

func TestStartBridgeOpPreservesLifeContextDuringStartErrorClassification(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		failWrite bool
	}{
		{name: "hello_write_error", failWrite: true},
		{name: "hello_read_error", failWrite: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tr := &lifeAwareFailTransport{failWrite: tc.failWrite}
			_, err := startBridgeOpWithOptions(context.Background(), tr, Host{Name: "box"}, api.OpSFTP, "", nil, nil)
			if tr.sawCancel.Load() {
				t.Fatalf("%s cancelled lifeCtx before streamBridgeStartError waited on proc", tc.name)
			}
			var ue *UserError
			if !errors.As(err, &ue) || ue.Code != "unreachable" {
				t.Fatalf("%s err = %v, want UserError code=unreachable", tc.name, err)
			}
		})
	}
}
