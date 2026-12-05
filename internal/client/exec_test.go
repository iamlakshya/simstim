package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestRunExecStreamCancelDoesNotHangOnStalledStdinWrite(t *testing.T) {
	s2cR, s2cW := io.Pipe()
	c2sR, c2sW := io.Pipe()
	defer s2cR.Close()
	defer c2sR.Close()

	writing := make(chan struct{})
	// Intentionally do NOT drain c2sR so protoStdinWriter.Write blocks on the
	// unbuffered pipe while holding proto.Writer's mutex.
	stopFn := func() {
		_ = s2cW.Close()
		_ = c2sW.Close()
	}
	es := newRemoteExecStream(bufio.NewReader(s2cR), proto.NewWriter(&notifyWriteWriter{w: c2sW, writing: writing}), stopFn, nil)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-writing
		cancel()
	}()

	done := make(chan error, 1)
	go func() {
		_, err := runExecStream(ctx, es, bytes.NewReader(bytes.Repeat([]byte("a"), 4096)), io.Discard, io.Discard)
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("runExecStream err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		_ = c2sR.Close()
		_ = s2cW.Close()
		t.Fatal("runExecStream hung after ctx cancel while stdin write was stalled")
	}
}

type notifyWriteWriter struct {
	w       io.Writer
	once    sync.Once
	writing chan struct{}
}

func (n *notifyWriteWriter) Write(p []byte) (int, error) {
	n.once.Do(func() { close(n.writing) })
	return n.w.Write(p)
}

func TestRunExecStreamNormalExitDoesNotHangOnStalledStdinWrite(t *testing.T) {
	s2cR, s2cW := io.Pipe()
	c2sR, c2sW := io.Pipe()
	defer s2cR.Close()
	defer c2sR.Close()

	writing := make(chan struct{})
	// Intentionally leave c2sR undrained so protoStdinWriter.Write blocks on the
	// unbuffered pipe while the remote command exits normally with TEnded.
	stopFn := func() {
		_ = s2cW.Close()
		_ = c2sW.Close()
	}
	es := newRemoteExecStream(bufio.NewReader(s2cR), proto.NewWriter(&notifyWriteWriter{w: c2sW, writing: writing}), stopFn, nil)

	go func() {
		<-writing
		b, _ := json.Marshal(proto.Ended{ExitCode: 0})
		_ = proto.NewWriter(s2cW).Write(proto.TEnded, b)
	}()

	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := runExecStream(context.Background(), es, bytes.NewReader(bytes.Repeat([]byte("a"), 4096)), io.Discard, io.Discard)
		done <- result{code: code, err: err}
	}()

	select {
	case res := <-done:
		if res.code != 0 || res.err != nil {
			t.Fatalf("runExecStream = (%d, %v), want (0, nil)", res.code, res.err)
		}
	case <-time.After(2 * time.Second):
		_ = c2sR.Close()
		_ = s2cW.Close()
		t.Fatal("runExecStream deadlocked on normal exit while stdin write was stalled")
	}

	t.Run("early_exit_closes_stdin_peer_before_eof", func(t *testing.T) {
		s2cR2, s2cW2 := io.Pipe()
		c2sR2, c2sW2 := io.Pipe()
		defer s2cR2.Close()
		defer c2sR2.Close()

		writeErrSeen := make(chan struct{})
		w := &notifyWriteWriter{w: c2sW2, writing: writeErrSeen}
		stopFn2 := func() {
			_ = s2cW2.Close()
			_ = c2sW2.Close()
		}
		es2 := newRemoteExecStream(bufio.NewReader(s2cR2), proto.NewWriter(w), stopFn2, nil)

		// Close the remote stdin reader before sending TEnded so the stdin pump
		// hits io.ErrClosedPipe before stopStdin() closes stopCh (as happens
		// when a remote command like `head -n 1` or `true` exits early).
		_ = c2sR2.Close()
		go func() {
			<-writeErrSeen
			b, _ := json.Marshal(proto.Ended{ExitCode: 0})
			_ = proto.NewWriter(s2cW2).Write(proto.TEnded, b)
		}()

		code, err := runExecStream(context.Background(), es2, bytes.NewReader(bytes.Repeat([]byte("a"), 4096)), io.Discard, io.Discard)
		if code != 0 || err != nil {
			t.Fatalf("runExecStream after early peer stdin close = (%d, %v), want (0, nil)", code, err)
		}
	})
}

type failingReadCloser struct {
	err error
}

func (f failingReadCloser) Read([]byte) (int, error) { return 0, f.err }
func (f failingReadCloser) Close() error             { return nil }

func TestRunExecStreamPropagatesStdinReadErrorAndClosesRemoteStdin(t *testing.T) {
	s2cR, s2cW := io.Pipe()
	c2sR, c2sW := io.Pipe()
	defer s2cR.Close()
	defer c2sR.Close()

	stopFn := func() {
		_ = s2cW.Close()
		_ = c2sW.Close()
	}
	es := newRemoteExecStream(bufio.NewReader(s2cR), proto.NewWriter(c2sW), stopFn, nil)

	// Remote command waits until it receives stdin EOF (empty TInput frame)
	// before exiting 0, just like `cat`.
	gotEOF := make(chan struct{})
	go func() {
		br := bufio.NewReader(c2sR)
		for {
			f, err := proto.Read(br)
			if err != nil {
				return
			}
			if f.Type == proto.TInput && len(f.Payload) == 0 {
				close(gotEOF)
				b, _ := json.Marshal(proto.Ended{ExitCode: 0})
				_ = proto.NewWriter(s2cW).Write(proto.TEnded, b)
				return
			}
		}
	}()

	boom := errors.New("boom stdin EIO")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	code, err := runExecStream(ctx, es, failingReadCloser{err: boom}, io.Discard, io.Discard)
	select {
	case <-gotEOF:
	default:
		t.Fatal("remote stdin never received EOF after stdin read error")
	}
	if code == 0 || !errors.Is(err, boom) {
		t.Fatalf("runExecStream = (%d, %v), want non-zero code and %v", code, err, boom)
	}
}

type blockingReadCloser struct {
	reading     chan struct{}
	readingOnce sync.Once
	unblock     chan struct{}
	closeOnce   sync.Once
	exitOnce    sync.Once
	exited      chan struct{}
}

func (b *blockingReadCloser) Read([]byte) (int, error) {
	b.readingOnce.Do(func() { close(b.reading) })
	<-b.unblock
	defer b.exitOnce.Do(func() { close(b.exited) })
	return 0, io.ErrClosedPipe
}

func (b *blockingReadCloser) Close() error {
	b.closeOnce.Do(func() { close(b.unblock) })
	return nil
}

func TestRunExecStreamJoinsBlockingReadCloser(t *testing.T) {
	s2cR, s2cW := io.Pipe()
	c2sR, c2sW := io.Pipe()
	defer s2cR.Close()
	defer c2sR.Close()
	go func() { _, _ = io.Copy(io.Discard, c2sR) }()

	rc := &blockingReadCloser{
		reading: make(chan struct{}),
		unblock: make(chan struct{}),
		exited:  make(chan struct{}),
	}
	es := newRemoteExecStream(bufio.NewReader(s2cR), proto.NewWriter(c2sW), func() {
		_ = s2cW.Close()
		_ = c2sW.Close()
	}, nil)
	go func() {
		// Wait until the stdin pump is genuinely blocked in Read before ending
		// the remote command, so runExecStream must interrupt and join it.
		<-rc.reading
		b, _ := json.Marshal(proto.Ended{ExitCode: 0})
		_ = proto.NewWriter(s2cW).Write(proto.TEnded, b)
	}()

	code, err := runExecStream(context.Background(), es, rc, io.Discard, io.Discard)
	if code != 0 || err != nil {
		t.Fatalf("runExecStream = (%d, %v), want (0, nil)", code, err)
	}
	select {
	case <-rc.exited:
	default:
		t.Fatal("blockingReadCloser goroutine was abandoned instead of closed and joined")
	}
}

func TestFindShellSessionAndUnwalledShellArgsUseAgentTable(t *testing.T) {
	shellKind := agents.DefaultShell()
	target := Session{ID: "root1", Agent: "claude", Cwd: "/work", Alive: true}
	list := []Session{
		target,
		{ID: "sh1", Agent: shellKind, Alive: true, SandboxOf: "root1"},
	}
	got, ok := FindShellSession(list, target)
	if !ok || got.ID != "sh1" {
		t.Fatalf("FindShellSession = (%+v, %v), want sh1", got, ok)
	}
	args, err := UnwalledShellArgs(Host{Name: "dev"}, target, ShellOptions{})
	if err != nil {
		t.Fatalf("UnwalledShellArgs: %v", err)
	}
	if args.Agent != shellKind {
		t.Fatalf("UnwalledShellArgs.Agent = %q, want %q", args.Agent, shellKind)
	}
}

type opaqueBlockingReader struct{}

func (opaqueBlockingReader) Read([]byte) (int, error) { select {} }

func TestStartOwnedStdinPumpRejectsNonInterruptibleReader(t *testing.T) {
	closed := false
	_, err := startOwnedStdinPump(io.Discard, func() error { closed = true; return nil }, nil, opaqueBlockingReader{})
	if err == nil {
		t.Fatal("expected error for non-interruptible reader")
	}
	if !closed {
		t.Fatal("expected closeWrite to be called when stdin setup fails")
	}
}

func TestStartOwnedStdinPumpPropagatesWriteErrorAndClosesStdin(t *testing.T) {
	boom := errors.New("broken remote stdin")
	closedCh := make(chan struct{})
	stop, err := startOwnedStdinPump(failingWriter{err: boom}, func() error { close(closedCh); return nil }, nil, bytes.NewReader([]byte("hello")))
	if err != nil {
		t.Fatalf("startOwnedStdinPump: %v", err)
	}
	select {
	case <-closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected closeWrite to run after stdin write failure")
	}
	if perr := stop(); !errors.Is(perr, boom) {
		t.Fatalf("stop() err = %v, want %v", perr, boom)
	}
}
