package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/redact"
	"github.com/iamlakshya/simstim/internal/version"
)

type blockingWriteCloser struct {
	entered   chan struct{}
	enterOnce sync.Once
	closed    chan struct{}
	once      sync.Once
}

func (b *blockingWriteCloser) Write(_ []byte) (int, error) {
	if b.entered != nil {
		b.enterOnce.Do(func() { close(b.entered) })
	}
	<-b.closed
	return 0, io.ErrClosedPipe
}

func (b *blockingWriteCloser) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

type mockLifecycleProc struct {
	stdin     io.WriteCloser
	stdout    io.Reader
	stderr    string
	killCount atomic.Int32
	waitCount atomic.Int32
	exited    chan struct{}
	closeOnce sync.Once
	onKill    func()
}

func (p *mockLifecycleProc) Stdin() io.WriteCloser { return p.stdin }
func (p *mockLifecycleProc) Stdout() io.Reader     { return p.stdout }
func (p *mockLifecycleProc) Stderr() string        { return p.stderr }
func (p *mockLifecycleProc) Kill() {
	p.killCount.Add(1)
	if p.onKill != nil {
		p.onKill()
	}
	p.closeOnce.Do(func() { close(p.exited) })
}
func (p *mockLifecycleProc) Wait() error {
	<-p.exited
	p.waitCount.Add(1)
	return nil
}

type mockStartTransport struct {
	proc Proc
}

func (m mockStartTransport) Run(context.Context, string, io.Reader) ([]byte, error) {
	return nil, errors.New("unused")
}
func (m mockStartTransport) Start(context.Context, string) (Proc, error) { return m.proc, nil }
func (m mockStartTransport) ReachHint() string                           { return "check network" }

func TestDialCancelsBlockedHelloWriteAndReapsProcess(t *testing.T) {
	_ = HelperVersion()
	outR, outW := io.Pipe()
	bwc := &blockingWriteCloser{entered: make(chan struct{}), closed: make(chan struct{})}
	proc := &mockLifecycleProc{
		stdin:  bwc,
		stdout: outR,
		stderr: "",
		exited: make(chan struct{}),
		onKill: func() {
			_ = bwc.Close()
			_ = outW.Close()
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-bwc.entered
		cancel()
	}()
	_, err := dial(ctx, Host{Name: "stuck"}, route{t: mockStartTransport{proc: proc}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("dial blocked hello err = %v, want context.Canceled", err)
	}
	if proc.killCount.Load() == 0 {
		t.Fatal("expected proc.Kill() on cancelled hello write")
	}
	if proc.waitCount.Load() == 0 {
		t.Fatal("expected proc.Wait() to reap process on cancelled hello write")
	}

	// Same check on startBridgeOpWithOptions (shared by OpenStreamOp and openBridgeStream).
	outR2, outW2 := io.Pipe()
	bwc2 := &blockingWriteCloser{entered: make(chan struct{}), closed: make(chan struct{})}
	proc2 := &mockLifecycleProc{
		stdin:  bwc2,
		stdout: outR2,
		stderr: "",
		exited: make(chan struct{}),
		onKill: func() {
			_ = bwc2.Close()
			_ = outW2.Close()
		},
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	go func() {
		<-bwc2.entered
		cancel2()
	}()
	if _, err := startBridgeOpWithOptions(ctx2, mockStartTransport{proc: proc2}, Host{Name: "stuck"}, "exec", "spawn", nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("startBridgeOpWithOptions blocked hello err = %v, want context.Canceled", err)
	}
	if proc2.killCount.Load() == 0 || proc2.waitCount.Load() == 0 {
		t.Fatalf("expected Kill and Wait on cancelled stream hello: kill=%d wait=%d", proc2.killCount.Load(), proc2.waitCount.Load())
	}
}

func TestDialUnexpectedFirstFrameReapsProcess(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	defer inR.Close()
	proc := &mockLifecycleProc{
		stdin:  inW,
		stdout: outR,
		stderr: "",
		exited: make(chan struct{}),
		onKill: func() {
			_ = inW.Close()
			_ = outW.Close()
		},
	}
	go func() {
		_, _ = proto.Read(bufio.NewReader(inR))
		_ = proto.NewWriter(outW).Write(proto.TOutput, []byte("wrong"))
	}()

	_, err := dial(context.Background(), Host{Name: "badhello"}, route{t: mockStartTransport{proc: proc}})
	if err == nil || !strings.Contains(err.Error(), "unexpected first frame") {
		t.Fatalf("dial unexpected first frame err = %v", err)
	}
	if proc.waitCount.Load() == 0 {
		t.Fatal("expected proc.Wait() to reap process on unexpected first frame")
	}
}

func TestConnMalformedResponseFailsPendingCall(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	proc := &mockLifecycleProc{
		stdin:  inW,
		stdout: outR,
		stderr: "",
		exited: make(chan struct{}),
		onKill: func() {
			_ = inW.Close()
			_ = outW.Close()
		},
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		br := bufio.NewReader(inR)
		pw := proto.NewWriter(outW)
		if _, err := proto.Read(br); err != nil {
			return
		}
		_ = pw.WriteJSON(proto.THello, proto.Hello{
			Magic:    proto.Magic,
			Protocol: version.Protocol,
			Version:  version.Version,
			Role:     "host",
		})
		if _, err := proto.Read(br); err != nil {
			return
		}
		// Send malformed TResponse JSON so readLoop must fail the connection immediately.
		_ = pw.Write(proto.TResponse, []byte("{not-json"))
		// Keep stdout open until closed by Kill/Close to verify Call doesn't wait for EOF.
		<-proc.exited
		_ = outW.Close()
	}()

	conn, err := dial(context.Background(), Host{Name: "box"}, route{t: mockStartTransport{proc: proc}})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	callCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = conn.Call(callCtx, "doctor", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "decode response frame") {
		t.Fatalf("Call with malformed response = %v, want decode response frame error", err)
	}
	conn.Close()
	if proc.waitCount.Load() == 0 {
		t.Fatal("Conn.Close did not reap proc.Wait")
	}
	<-srvDone

	// Deterministic check for the writeFrameCtx <-c.done race: when a write
	// blocks while the connection fails with a specific error, writeFrameCtx
	// must surface that first error rather than generic ErrClosed.
	cause := errors.New("decode response frame: synthetic")
	wDone := make(chan struct{})
	c2 := &Conn{
		done:    make(chan struct{}),
		pending: map[uint64]chan proto.Response{},
		stdin:   nopWriteCloser{},
		proc: &mockLifecycleProc{
			exited: make(chan struct{}),
			onKill: func() { close(wDone) },
		},
	}
	started := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		errCh <- c2.writeFrameCtx(context.Background(), func() error {
			close(started)
			<-wDone
			return io.ErrClosedPipe
		})
	}()
	<-started
	c2.fail(cause)
	if werr := <-errCh; !errors.Is(werr, cause) {
		t.Fatalf("writeFrameCtx on failed conn = %v, want %v", werr, cause)
	}
}

type failingWriter struct {
	err error
}

func (f failingWriter) Write([]byte) (int, error) { return 0, f.err }

func TestRunExecStreamPropagatesOutputWriteErrorWithoutDeadlock(t *testing.T) {
	s2cR, s2cW := io.Pipe()
	c2sR, c2sW := io.Pipe()
	defer c2sR.Close()

	stopFn := func() {
		_ = s2cW.Close()
		_ = c2sW.Close()
	}
	es := newRemoteExecStream(bufio.NewReader(s2cR), proto.NewWriter(c2sW), stopFn, nil)

	// Drain client->server frames so Signal("TERM") never blocks.
	go func() { _, _ = io.Copy(io.Discard, c2sR) }()

	// Stream several stdout chunks followed by TEnded.
	go func() {
		pw := proto.NewWriter(s2cW)
		for range 5 {
			if err := pw.Write(proto.TOutput, append([]byte{1}, bytes.Repeat([]byte("x"), 1024)...)); err != nil {
				return
			}
		}
		b, _ := json.Marshal(proto.Ended{ExitCode: 0})
		_ = pw.Write(proto.TEnded, b)
	}()

	boom := errors.New("broken stdout pipe")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	code, err := runExecStream(ctx, es, nil, failingWriter{err: boom}, io.Discard)
	if code != 1 || !errors.Is(err, boom) {
		t.Fatalf("runExecStream failing stdout = (%d, %v), want (1, %v)", code, err, boom)
	}
}

func newLoopbackTCPPair(t *testing.T) (io.ReadCloser, io.WriteCloser) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			acceptErr <- aerr
			return
		}
		accepted <- c
	}()
	pw, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case aerr := <-acceptErr:
		_ = pw.Close()
		t.Fatal(aerr)
	case pr := <-accepted:
		return pr, pw
	}
	return nil, nil
}

func TestRunExecStreamStopsAndJoinsOpenPollableStdin(t *testing.T) {
	runCheck := func(t *testing.T, pr io.ReadCloser, pw io.WriteCloser) {
		t.Helper()
		defer pr.Close()
		defer pw.Close()

		s2cR, s2cW := io.Pipe()
		c2sR, c2sW := io.Pipe()
		defer c2sR.Close()
		go func() { _, _ = io.Copy(io.Discard, c2sR) }()

		es := newRemoteExecStream(bufio.NewReader(s2cR), proto.NewWriter(c2sW), func() {
			_ = s2cW.Close()
			_ = c2sW.Close()
		}, nil)
		go func() {
			b, _ := json.Marshal(proto.Ended{ExitCode: 0})
			_ = proto.NewWriter(s2cW).Write(proto.TEnded, b)
		}()

		code, err := runExecStream(context.Background(), es, pr, io.Discard, io.Discard)
		if code != 0 || err != nil {
			t.Fatalf("runExecStream with open stdin = (%d, %v), want (0, nil)", code, err)
		}

		// Because the stdin pump was stopped and joined (and its deadline cleared),
		// bytes written now must still arrive intact on pr without being stolen.
		want := "next-command-input\n"
		if _, err := io.WriteString(pw, want); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(pr, buf); err != nil {
			t.Fatalf("read after runExecStream failed: %v", err)
		}
		if string(buf) != want {
			t.Fatalf("subsequent read = %q, want %q", buf, want)
		}
	}

	if runtime.GOOS != "windows" {
		t.Run("os_pipe", func(t *testing.T) {
			pr, pw, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			runCheck(t, pr, pw)
		})
	}
	// On Windows, os.Pipe does not support SetReadDeadline; a loopback TCP conn
	// exercises the pollable SetReadDeadline stop/join/clear contract on all OSes.
	t.Run("tcp_conn", func(t *testing.T) {
		pr, pw := newLoopbackTCPPair(t)
		runCheck(t, pr, pw)
	})
}

func TestLineLoggerCapsUnterminatedStderrLine(t *testing.T) {
	ResetFlightRecorder()
	ll := &lineLogger{}
	chunk := bytes.Repeat([]byte("A"), 1024)
	for range 128 {
		if _, err := ll.Write(chunk); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if len(ll.buf) > maxDebugStderrLineBytes {
		t.Fatalf("lineLogger buffered %d bytes, want <= %d", len(ll.buf), maxDebugStderrLineBytes)
	}
	if !ll.truncated {
		t.Fatal("expected lineLogger.truncated to be true")
	}
	if _, err := ll.Write([]byte("\n")); err != nil {
		t.Fatalf("Write newline: %v", err)
	}
	if len(ll.buf) != 0 || ll.truncated {
		t.Fatalf("after newline: len(buf)=%d truncated=%v, want 0 false", len(ll.buf), ll.truncated)
	}
	recs := FlightRecords(10)
	found := false
	for _, r := range recs {
		if strings.Contains(r.Text, "truncated=true") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected truncated=true in flight records, got %+v", recs)
	}
}

func TestLineLoggerRedactsSecretsAndOmitsOversizedLines(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	ResetFlightRecorder()
	dbgPath, err := StartDebug(DebugOptions{Cats: diag.CatsOf([]string{diag.CatNet})})
	if err != nil {
		t.Fatalf("StartDebug: %v", err)
	}
	t.Cleanup(func() { StopDebug(io.Discard) })

	ghTok := "ghp_" + strings.Repeat("a1B2", 9)
	antKey := "sk-ant-api03-" + strings.Repeat("c3D4", 22)

	ll := &lineLogger{}
	// 1. Normal stderr line redacts credential shapes and strips control chars.
	if _, err := ll.Write([]byte("ssh auth failed: \x1b[31m" + ghTok + "\x1b[0m\n")); err != nil {
		t.Fatalf("Write normal line: %v", err)
	}
	// 2. Oversized line with a token straddling the 16 KiB cap is omitted whole.
	straddle := strings.Repeat("B", maxDebugStderrLineBytes-10) + antKey + "\n"
	if _, err := ll.Write([]byte(straddle)); err != nil {
		t.Fatalf("Write oversized line: %v", err)
	}
	StopDebug(io.Discard)

	rawDebug, err := os.ReadFile(dbgPath)
	if err != nil {
		t.Fatalf("read debug file: %v", err)
	}
	dbgText := string(rawDebug)
	if strings.Contains(dbgText, ghTok) || strings.Contains(dbgText, antKey) || strings.Contains(dbgText, antKey[:20]) {
		t.Fatalf("debug file leaked secret or straddling prefix:\n%s", dbgText)
	}
	var sawRedacted, sawOmitted bool
	for _, line := range strings.Split(strings.TrimSpace(dbgText), "\n") {
		var rec diag.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode debug record %q: %v", line, err)
		}
		if strings.Contains(rec.Text, redact.PlaceholderForPattern("github-pat")) {
			sawRedacted = true
		}
		if strings.Contains(rec.Text, oversizedDebugStderrNotice) {
			sawOmitted = true
		}
	}
	if !sawRedacted {
		t.Fatalf("debug file missing github-pat redaction marker:\n%s", dbgText)
	}
	if !sawOmitted {
		t.Fatalf("debug file missing oversized stderr omission notice:\n%s", dbgText)
	}
	for _, r := range FlightRecords(20) {
		if strings.Contains(r.Text, ghTok) || strings.Contains(r.Text, antKey) || strings.Contains(r.Text, antKey[:20]) {
			t.Fatalf("flight record leaked secret or straddling prefix: %+v", r)
		}
	}
}
