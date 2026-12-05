package mcp_test

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	internalmcp "github.com/iamlakshya/simstim/internal/mcp"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestStructuredErrorsAndJSONSafeStdioTransport(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{
		Name:      "box",
		SSH:       "box.internal",
		WallFloor: api.LevelProcess,
	})
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	fc := &fakeConn{
		sessions: []client.Session{{
			ID:        "abcd2345",
			Name:      "bidi-\u202e-name",
			Agent:     "shell",
			Alive:     true,
			State:     api.StateIdle,
			Cols:      80,
			Rows:      24,
			CreatedAt: now,
			Since:     now,
		}},
		peekData: []byte("safe screen\r\n"),
		peekCols: 80,
		peekRows: 24,
	}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			return fc, nil
		},
	})
	srv := internalmcp.New(eng, "0.2.0-test")

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	tap := &teeWriter{w: outW}

	serveDone := make(chan error, 1)
	go func() {
		err := srv.Serve(context.Background(), inR, tap)
		_ = outW.Close()
		serveDone <- err
	}()

	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "stdio-test-client", Version: "1.0.0"}, nil)
	cs, err := cli.Connect(context.Background(), &sdkmcp.IOTransport{
		Reader: outR,
		Writer: inW,
	}, nil)
	if err != nil {
		t.Fatalf("client stdio connect: %v", err)
	}

	res, err := cs.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "sessions_show",
		Arguments: map[string]any{"session": "box/missing"},
	})
	if err != nil {
		t.Fatalf("sessions_show missing protocol err: %v", err)
	}
	se := decodeStructuredError(t, res)
	if se.Kind != "not_found" || se.Exit != 3 {
		t.Fatalf("missing session error = %+v, want not_found/3", se)
	}

	res, err = cs.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name:      "sessions_show",
		Arguments: map[string]any{"session": "box/abcd2345"},
	})
	if err != nil {
		t.Fatalf("sessions_show bidi: %v", err)
	}
	raw := mustMarshalStructured(t, res, "session")
	var shown schema.Session
	if err := json.Unmarshal(raw, &shown); err != nil || !strings.Contains(shown.Name, "\u202e") {
		t.Fatalf("shown bidi = %+v (err=%v)", shown, err)
	}

	if err := cs.Close(); err != nil {
		t.Fatalf("client close: %v", err)
	}
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("Serve returned error on clean EOF: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after client closed stdin")
	}

	tap.mu.Lock()
	wire := tap.buf.String()
	tap.mu.Unlock()
	if strings.Contains(wire, "\u202e") {
		t.Errorf("raw unescaped bidi U+202E leaked to stdout wire: %q", wire)
	}
	if !strings.Contains(wire, `\u202e`) {
		t.Errorf("expected escaped \\u202e on stdout wire: %q", wire)
	}
}

func TestCancelContextStopsServeCleanly(t *testing.T) {
	t.Parallel()
	srv := internalmcp.New(engine.New(engine.Deps{Store: newTestStore(t)}), "0.2.0-test")
	inR, inW := io.Pipe()
	defer func() { _ = inW.Close() }()
	_, outW := io.Pipe()
	defer func() { _ = outW.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, inR, outW)
	}()

	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve after cancel returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not exit after context cancellation")
	}
}

type blockingReadCloser struct {
	entered   chan struct{}
	exited    chan struct{}
	closed    chan struct{}
	enterOnce sync.Once
	exitOnce  sync.Once
	closeOnce sync.Once
}

func newBlockingReadCloser() *blockingReadCloser {
	return &blockingReadCloser{
		entered: make(chan struct{}),
		exited:  make(chan struct{}),
		closed:  make(chan struct{}),
	}
}

func (b *blockingReadCloser) Read(_ []byte) (int, error) {
	b.enterOnce.Do(func() { close(b.entered) })
	<-b.closed
	b.exitOnce.Do(func() { close(b.exited) })
	return 0, io.ErrClosedPipe
}

func (b *blockingReadCloser) Close() error {
	b.closeOnce.Do(func() { close(b.closed) })
	return nil
}

type blockingWriteCloser struct {
	entered   chan struct{}
	exited    chan struct{}
	closed    chan struct{}
	enterOnce sync.Once
	exitOnce  sync.Once
	closeOnce sync.Once
}

func newBlockingWriteCloser() *blockingWriteCloser {
	return &blockingWriteCloser{
		entered: make(chan struct{}),
		exited:  make(chan struct{}),
		closed:  make(chan struct{}),
	}
}

func (b *blockingWriteCloser) Write(_ []byte) (int, error) {
	b.enterOnce.Do(func() { close(b.entered) })
	<-b.closed
	b.exitOnce.Do(func() { close(b.exited) })
	return 0, io.ErrClosedPipe
}

func (b *blockingWriteCloser) Close() error {
	b.closeOnce.Do(func() { close(b.closed) })
	return nil
}

func TestCancelContextInterruptsBlockedReadAndWrite(t *testing.T) {
	t.Parallel()

	t.Run("blocked read unblocks decoder goroutine", func(t *testing.T) {
		t.Parallel()
		srv := internalmcp.New(engine.New(engine.Deps{Store: newTestStore(t)}), "0.2.0-test")
		br := newBlockingReadCloser()
		_, outW := io.Pipe()
		defer func() { _ = outW.Close() }()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- srv.Serve(ctx, br, outW)
		}()

		select {
		case <-br.entered:
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("SDK reader never entered Read")
		}

		cancel()
		select {
		case <-br.exited:
		case <-time.After(5 * time.Second):
			t.Fatal("blocked Read did not return after context cancellation (reader Close was discarded)")
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Serve after cancel returned %v, want nil", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Serve did not exit after blocked Read was interrupted")
		}
	})

	t.Run("blocked write interrupts shutdown cleanly", func(t *testing.T) {
		t.Parallel()
		srv := internalmcp.New(engine.New(engine.Deps{Store: newTestStore(t)}), "0.2.0-test")
		inR, inW := io.Pipe()
		defer func() { _ = inW.Close() }()
		bw := newBlockingWriteCloser()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- srv.Serve(ctx, inR, bw)
		}()

		initMsg := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}` + "\n"
		if _, err := io.WriteString(inW, initMsg); err != nil {
			cancel()
			t.Fatalf("write initialize: %v", err)
		}

		select {
		case <-bw.entered:
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("server never entered Write for initialize response")
		}

		cancel()
		select {
		case <-bw.exited:
		case <-time.After(5 * time.Second):
			t.Fatal("blocked Write did not return after context cancellation (writer Close was discarded)")
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Serve after cancel during blocked write returned %v, want nil", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Serve hung during shutdown while Write was blocked")
		}
	})
}
