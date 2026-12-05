package sdk_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/sdk"
)

func TestBoundedLineLimitAndUnexpectedEOF(t *testing.T) {
	t.Run("oversized inbound line fails bounded", func(t *testing.T) {
		cToSR, cToSW := io.Pipe()
		sToCR, sToCW := io.Pipe()
		go func() {
			defer func() { _ = sToCW.Close() }()
			sc := bufio.NewScanner(cToSR)
			if sc.Scan() {
				_, _ = fmt.Fprintf(sToCW, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"pad\":%q}}\n", strings.Repeat("x", 512))
			}
		}()

		cl, err := sdk.NewStreamClient(sToCR, cToSW, sdk.StreamOptions{MaxLineBytes: 128})
		if err != nil {
			t.Fatalf("NewStreamClient: %v", err)
		}
		defer func() { _ = cl.Close() }()

		_, err = cl.Discover(context.Background())
		if err == nil || !strings.Contains(err.Error(), "exceeded 128 bytes") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("Discover oversized line err = %v, want bounded-size error with Try: hint", err)
		}
	})

	t.Run("unexpected EOF wakes pending call", func(t *testing.T) {
		cToSR, cToSW := io.Pipe()
		sToCR, sToCW := io.Pipe()
		go func() {
			sc := bufio.NewScanner(cToSR)
			_ = sc.Scan()
			_ = sToCW.Close()
		}()

		cl, err := sdk.NewStreamClient(sToCR, cToSW, sdk.StreamOptions{})
		if err != nil {
			t.Fatalf("NewStreamClient: %v", err)
		}
		defer func() { _ = cl.Close() }()

		_, err = cl.Discover(context.Background())
		if err == nil || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("Discover EOF err = %v, want error with Try: hint", err)
		}
	})

	t.Run("malformed JSON and invalid envelopes fail once with single hint", func(t *testing.T) {
		cases := []struct {
			name string
			line string
		}{
			{name: "invalid_json", line: "not-json\n"},
			{name: "missing_jsonrpc", line: "{\"id\":1}\n"},
			{name: "wrong_version", line: "{\"jsonrpc\":\"1.0\",\"id\":1,\"result\":{}}\n"},
			{name: "missing_result_and_error", line: "{\"jsonrpc\":\"2.0\",\"id\":1}\n"},
			{name: "both_result_and_error", line: "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{},\"error\":{\"code\":-32600,\"message\":\"bad\"}}\n"},
			{name: "notification_with_result", line: "{\"jsonrpc\":\"2.0\",\"method\":\"api.progress\",\"result\":{}}\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cToSR, cToSW := io.Pipe()
				sToCR, sToCW := io.Pipe()
				go func() {
					defer func() { _ = sToCW.Close() }()
					sc := bufio.NewScanner(cToSR)
					if sc.Scan() {
						_, _ = io.WriteString(sToCW, tc.line)
					}
				}()

				cl, err := sdk.NewStreamClient(sToCR, cToSW, sdk.StreamOptions{})
				if err != nil {
					t.Fatalf("NewStreamClient: %v", err)
				}
				defer func() { _ = cl.Close() }()

				_, err = cl.Discover(context.Background())
				if err == nil {
					t.Fatalf("Discover succeeded on malformed frame %q, want error", tc.line)
				}
				if strings.Count(err.Error(), "sdk:") != 1 {
					t.Fatalf("Discover err %q has %d sdk: prefixes, want 1", err, strings.Count(err.Error(), "sdk:"))
				}
				if strings.Count(err.Error(), "Try:") != 1 {
					t.Fatalf("Discover err %q has %d Try: hints, want 1", err, strings.Count(err.Error(), "Try:"))
				}
			})
		}

		// Deterministically exercise the writeJSON -> <-c.closedCh -> handleCallWriteError
		// path when readLoop fails the transport while a request write is in flight.
		t.Run("read_failure_during_in_flight_write", func(t *testing.T) {
			sToCR, sToCW := io.Pipe()
			defer sToCW.Close()

			gw := &gatedWriter{
				entered: make(chan struct{}),
				release: make(chan struct{}),
			}
			cl, err := sdk.NewStreamClient(sToCR, gw, sdk.StreamOptions{})
			if err != nil {
				t.Fatalf("NewStreamClient: %v", err)
			}
			defer func() {
				close(gw.release)
				_ = cl.Close()
			}()

			errCh := make(chan error, 1)
			go func() {
				_, derr := cl.Discover(context.Background())
				errCh <- derr
			}()

			select {
			case <-gw.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("writeLoop did not enter gatedWriter.Write")
			}
			_, _ = io.WriteString(sToCW, "{\"id\":1}\n")

			select {
			case err := <-errCh:
				if err == nil {
					t.Fatal("Discover succeeded after malformed envelope during blocked write, want error")
				}
				if strings.Count(err.Error(), "sdk:") != 1 {
					t.Fatalf("Discover err %q has %d sdk: prefixes, want 1", err, strings.Count(err.Error(), "sdk:"))
				}
				if strings.Count(err.Error(), "Try:") != 1 {
					t.Fatalf("Discover err %q has %d Try: hints, want 1", err, strings.Count(err.Error(), "Try:"))
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Discover did not return after readLoop failed transport")
			}
		})
	})
}

func TestBlockedWriteHonorsCancelAndClose(t *testing.T) {
	// Unread cToSR causes writes to cToSW to block indefinitely.
	cToSR, cToSW := io.Pipe()
	defer cToSR.Close()
	sToCR, sToCW := io.Pipe()
	defer sToCW.Close()

	cl, err := sdk.NewStreamClient(sToCR, cToSW, sdk.StreamOptions{})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_, err = cl.Discover(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Discover on blocked pipe = %v, want context.DeadlineExceeded", err)
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- cl.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close on blocked write returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Client.Close deadlocked while a write was blocked")
	}
}

func TestOversizedLineWithoutNewlineFailsImmediately(t *testing.T) {
	cToSR, cToSW := io.Pipe()
	sToCR, sToCW := io.Pipe()
	defer sToCW.Close()

	go func() {
		sc := bufio.NewScanner(cToSR)
		if sc.Scan() {
			// Write > MaxLineBytes with NO trailing newline and keep pipe open.
			_, _ = io.WriteString(sToCW, strings.Repeat("x", 300))
		}
	}()

	cl, err := sdk.NewStreamClient(sToCR, cToSW, sdk.StreamOptions{MaxLineBytes: 128})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}
	defer func() { _ = cl.Close() }()

	done := make(chan error, 1)
	go func() {
		_, err := cl.Discover(context.Background())
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "exceeded 128 bytes") {
			t.Fatalf("Discover err = %v, want immediate bounded-size error", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SDK drained oversized unterminated line instead of failing immediately")
	}
}

type gatedWriter struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	entered  chan struct{}
	release  chan struct{}
	gateOnce sync.Once
	closed   bool
}

func (g *gatedWriter) Write(p []byte) (int, error) {
	g.gateOnce.Do(func() {
		close(g.entered)
		<-g.release
	})
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return 0, io.ErrClosedPipe
	}
	return g.buf.Write(p)
}

func (g *gatedWriter) Close() error {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	return nil
}

func (g *gatedWriter) String() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.String()
}

func TestCancelDuringBlockedWriteEmitsCancelAndPreservesDeadline(t *testing.T) {
	t.Parallel()
	sToCR, sToCW := io.Pipe()
	defer sToCW.Close()

	gw := &gatedWriter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	cl, err := sdk.NewStreamClient(sToCR, gw, sdk.StreamOptions{})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}
	defer func() {
		_ = cl.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- cl.Call(ctx, "sessions.start", map[string]any{"host": "my-vps"}, nil)
	}()

	select {
	case <-gw.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("writeLoop did not enter gatedWriter.Write")
	}

	// Call must return context.DeadlineExceeded (not context.Canceled) while
	// writeLoop is still blocked in Write.
	select {
	case err := <-errCh:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Call err = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		close(gw.release)
		t.Fatal("Call did not return on deadline during blocked write")
	}

	// Releasing the writer must transmit the request AND follow it immediately
	// with a $/cancelRequest notification for id 1.
	close(gw.release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		wire := gw.String()
		if strings.Contains(wire, `"method":"sessions.start"`) && strings.Contains(wire, `"method":"$/cancelRequest"`) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("wire output missing $/cancelRequest after late write:\n%s", gw.String())
}

func TestOutboundOversizedRequestRejectedLocally(t *testing.T) {
	t.Parallel()
	sToCR, sToCW := io.Pipe()
	defer sToCW.Close()

	var written bytes.Buffer
	w := &recordingWriteCloser{buf: &written}
	cl, err := sdk.NewStreamClient(sToCR, w, sdk.StreamOptions{MaxLineBytes: 256})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}
	defer cl.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = cl.SendSession(ctx, sdk.SendSessionOptions{
		Session: "my-vps/abcd2345",
		Text:    strings.Repeat("x", 400),
	})
	if err == nil || !strings.Contains(err.Error(), "exceeds 256 bytes") {
		t.Fatalf("oversized SendSession err = %v, want local size limit error", err)
	}
	if strings.Count(err.Error(), "sdk:") != 1 || strings.Count(err.Error(), "Try:") != 1 {
		t.Fatalf("oversized SendSession err %q must have 1 sdk: prefix and 1 Try: hint", err)
	}
	if w.len() != 0 {
		t.Fatalf("oversized request wrote %d bytes to transport, want 0", w.len())
	}
}

func TestMaxLineBytesRejectsOverflowLimit(t *testing.T) {
	t.Parallel()
	sToCR, sToCW := io.Pipe()
	defer sToCW.Close()
	w := &recordingWriteCloser{buf: &bytes.Buffer{}}

	if _, err := sdk.NewStreamClient(sToCR, w, sdk.StreamOptions{MaxLineBytes: math.MaxInt}); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("NewStreamClient(MaxLineBytes=math.MaxInt) err = %v, want error with Try: hint", err)
	}
	if _, err := sdk.Open(context.Background(), sdk.Options{MaxLineBytes: math.MaxInt}); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("Open(MaxLineBytes=math.MaxInt) err = %v, want error with Try: hint", err)
	}
}

type recordingWriteCloser struct {
	mu  sync.Mutex
	buf *bytes.Buffer
}

func (r *recordingWriteCloser) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Write(p)
}

func (r *recordingWriteCloser) Close() error { return nil }

func (r *recordingWriteCloser) len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Len()
}

type partialFailWriter struct {
	mu         sync.Mutex
	calls      int
	closeCalls int
	writes     bytes.Buffer
}

func (w *partialFailWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls++
	if w.calls == 1 {
		half := min(16, len(p))
		_, _ = w.writes.Write(p[:half])
		return half, errors.New("short write")
	}
	return w.writes.Write(p)
}

func (w *partialFailWriter) Close() error {
	w.mu.Lock()
	w.closeCalls++
	w.mu.Unlock()
	return nil
}

func TestPartialWriteErrorFailsTransportTerminally(t *testing.T) {
	t.Parallel()
	sToCR, sToCW := io.Pipe()
	defer sToCW.Close()

	pw := &partialFailWriter{}
	cl, err := sdk.NewStreamClient(sToCR, pw, sdk.StreamOptions{})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := cl.Discover(ctx); err == nil {
		t.Fatal("first Discover succeeded on failing writer, want error")
	}

	// Second call must fail immediately because the transport was closed
	// terminally after the partial write error (no second write attempted).
	if _, err := cl.Discover(ctx); err == nil {
		t.Fatal("second Discover succeeded after terminal write failure, want error")
	}
	if err := cl.Close(); err != nil {
		t.Fatalf("Close after terminal write failure: %v", err)
	}
	pw.mu.Lock()
	calls := pw.calls
	closeCalls := pw.closeCalls
	pw.mu.Unlock()
	if calls != 1 {
		t.Fatalf("writer Write calls = %d, want 1 (transport must close on partial write error)", calls)
	}
	if closeCalls != 1 {
		t.Fatalf("writer Close calls = %d, want 1 (failWriteTransport and Close must share closeOutOnce)", closeCalls)
	}
}

func TestFatalReadErrorClosesChildStdoutPipePromptly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test helper")
	}
	// Do not call t.Parallel(): writing 0o700 scripts while another parallel
	// test forks can inherit the write descriptor and trigger ETXTBSY (go#22315).
	stub := filepath.Join(t.TempDir(), "oversize-child.sh")
	// Write a >256 KiB line (larger than Linux's 64 KiB pipe buffer) so the
	// child blocks in write(1, ...) unless the SDK closes its stdout read pipe.
	script := "#!/bin/sh\nhead -c 262144 /dev/zero | tr '\\0' 'x'\nprintf '\\n'\n"
	if err := os.WriteFile(stub, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	cl, err := sdk.Open(context.Background(), sdk.Options{
		Binary:       stub,
		MaxLineBytes: 128,
	})
	if err != nil {
		t.Fatalf("sdk.Open: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = cl.Discover(ctx)
	if err == nil || !strings.Contains(err.Error(), "exceeded 128 bytes") {
		t.Fatalf("Discover err = %v, want oversized inbound line error", err)
	}

	start := time.Now()
	_ = cl.Close()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Close took %v after oversized inbound frame (want prompt EPIPE shutdown, not 5s SIGKILL stall)", elapsed)
	}
}
