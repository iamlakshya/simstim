package stdioapi_test

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
	"github.com/iamlakshya/simstim/internal/stdioapi"
)

func TestStdinEOFLetsInFlightRequestsFinish(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})

	inHandler := make(chan struct{})
	releaseHandler := make(chan struct{})
	conn := &fakeConn{
		sessions: []client.Session{{
			ID: "abcd2345", Name: "work", Agent: "claude", Alive: true, State: api.StateIdle,
		}},
		onList: func(ctx context.Context) ([]client.Session, error) {
			close(inHandler)
			select {
			case <-releaseHandler:
				return []client.Session{{
					ID: "abcd2345", Name: "work", Agent: "claude", Alive: true, State: api.StateIdle,
				}}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			return conn, nil
		},
	})

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	srv := stdioapi.New(eng, "0.2.0-test", "1.0")
	serveDone := make(chan error, 1)
	go func() {
		err := srv.Serve(context.Background(), inR, outW)
		_ = outW.Close()
		serveDone <- err
	}()

	// Write one request, wait until its handler is running, then close stdin (EOF).
	reqLine := `{"jsonrpc":"2.0","id":3,"method":"sessions.list","params":{"host":"my-vps"}}` + "\n"
	if _, err := io.WriteString(inW, reqLine); err != nil {
		t.Fatalf("write request: %v", err)
	}
	select {
	case <-inHandler:
	case <-time.After(3 * time.Second):
		t.Fatal("sessions.list handler did not start")
	}
	// Close stdin while the request is still in flight.
	if err := inW.Close(); err != nil {
		t.Fatalf("close stdin: %v", err)
	}

	// Hold the handler briefly after EOF, then release it.
	time.Sleep(80 * time.Millisecond)
	close(releaseHandler)

	rawOut, err := io.ReadAll(outR)
	if err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	select {
	case serr := <-serveDone:
		if serr != nil {
			t.Fatalf("Serve returned %v", serr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not exit after in-flight request finished")
	}

	lines := strings.Split(strings.TrimSpace(string(rawOut)), "\n")
	if len(lines) != 1 {
		t.Fatalf("got %d stdout lines (%q), want 1 response line", len(lines), string(rawOut))
	}
	var msg wireMsg
	if err := json.Unmarshal([]byte(lines[0]), &msg); err != nil {
		t.Fatalf("invalid JSON response %q: %v", lines[0], err)
	}
	if msg.Error != nil {
		t.Fatalf("unexpected RPC error after stdin EOF: %+v", msg.Error)
	}
	var res schema.APISessionListResult
	if err := json.Unmarshal(msg.Result, &res); err != nil {
		t.Fatalf("decode APISessionListResult: %v (%s)", err, msg.Result)
	}
	if len(res.Hosts) != 1 || res.Hosts[0].Error != "" || len(res.Hosts[0].Sessions) != 1 || res.Hosts[0].Sessions[0].ID != "abcd2345" {
		t.Fatalf("sessions.list after stdin EOF = %+v, want 1 session with no error", res)
	}
}

func TestStdinEOFDrainCancelsOnParentContextAndTimeout(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})

	t.Run("parent_ctx_cancels_immediately_during_drain", func(t *testing.T) {
		t.Parallel()
		started := make(chan struct{})
		conn := &fakeConn{
			onList: func(ctx context.Context) ([]client.Session, error) {
				close(started)
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		eng := engine.New(engine.Deps{
			Store: store,
			Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
				return conn, nil
			},
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		reqLine := `{"jsonrpc":"2.0","id":1,"method":"sessions.list","params":{"host":"my-vps"}}` + "\n"
		srv := stdioapi.New(eng, "0.2.0-test", "1.0")
		done := make(chan error, 1)
		go func() {
			done <- srv.Serve(ctx, strings.NewReader(reqLine), io.Discard)
		}()

		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("handler did not start")
		}
		// Stdin is already at EOF via strings.NewReader; handler must stay alive until ctx cancels.
		select {
		case err := <-done:
			t.Fatalf("Serve exited prematurely on stdin EOF before ctx cancel: %v", err)
		case <-time.After(60 * time.Millisecond):
		}

		// Simulating SIGINT/SIGTERM cancels in-flight requests immediately.
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Serve returned %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Serve did not cancel in-flight request when parent ctx cancelled")
		}
	})

	t.Run("drain_timeout_bounds_stuck_request", func(t *testing.T) {
		t.Parallel()
		conn := &fakeConn{
			onList: func(ctx context.Context) ([]client.Session, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		eng := engine.New(engine.Deps{
			Store: store,
			Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
				return conn, nil
			},
		})
		reqLine := `{"jsonrpc":"2.0","id":2,"method":"sessions.list","params":{"host":"my-vps"}}` + "\n"
		srv := stdioapi.New(eng, "0.2.0-test", "1.0")
		srv.EOFDrainTimeout = 100 * time.Millisecond
		done := make(chan error, 1)
		go func() {
			done <- srv.Serve(context.Background(), strings.NewReader(reqLine), io.Discard)
		}()

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Serve returned %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Serve ignored EOFDrainTimeout on stuck request")
		}
	})
}

func TestServeCancelWithOpenStdinAndBlockedStdout(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, client.Host{Name: "my-vps", SSH: "my-vps"})

	t.Run("cancel_returns_promptly_while_stdin_open", func(t *testing.T) {
		t.Parallel()
		eng := engine.New(engine.Deps{Store: store})
		inR, inW := io.Pipe()
		defer inW.Close()
		outR, outW := io.Pipe()
		defer outR.Close()

		ctx, cancel := context.WithCancel(context.Background())
		srv := stdioapi.New(eng, "0.2.0-test", "1.0")
		done := make(chan error, 1)
		go func() {
			err := srv.Serve(ctx, inR, outW)
			_ = outW.Close()
			done <- err
		}()

		time.Sleep(30 * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Serve returned %v after cancel, want nil", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Serve hung on open stdin pipe after context cancellation")
		}
	})

	t.Run("eof_drain_timeout_aborts_blocked_stdout_write", func(t *testing.T) {
		t.Parallel()
		conn := &fakeConn{
			sessions: []client.Session{{ID: "abcd2345", Name: "work", Alive: true}},
		}
		eng := engine.New(engine.Deps{
			Store: store,
			Dial:  func(context.Context, client.Host, bool) (engine.SessionConn, error) { return conn, nil },
		})
		// Unread io.Pipe blocks outW.Write indefinitely until aborted.
		outR, outW := io.Pipe()
		defer outR.Close()

		srv := stdioapi.New(eng, "0.2.0-test", "1.0")
		srv.EOFDrainTimeout = 100 * time.Millisecond
		reqLine := `{"jsonrpc":"2.0","id":1,"method":"sessions.list","params":{"host":"my-vps"}}` + "\n"
		done := make(chan error, 1)
		go func() {
			done <- srv.Serve(context.Background(), strings.NewReader(reqLine), outW)
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Serve deadlocked in EOFDrainTimeout while stdout write was blocked")
		}
	})
}

func TestServeParentCancelUnblocksInlineStdoutWrite(t *testing.T) {
	t.Parallel()
	outR, outW := io.Pipe()
	defer outR.Close()

	srv := stdioapi.New(engine.New(engine.Deps{}), "0.2.0-test", "1.0")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, strings.NewReader("{}\n"), outW)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve on cancelled blocked inline write = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		_ = outR.Close()
		t.Fatal("Serve stayed blocked on inline stdout write after parent cancellation")
	}
}

type blockingNonCloserReader struct {
	mu      sync.Mutex
	closed  bool
	unblock chan struct{}
	exited  chan struct{}
}

func (r *blockingNonCloserReader) Read(_ []byte) (int, error) {
	<-r.unblock
	close(r.exited)
	return 0, io.EOF
}

func (r *blockingNonCloserReader) interrupt() {
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.unblock)
	}
	r.mu.Unlock()
}

func TestServeInterruptInputJoinsReaderGoroutine(t *testing.T) {
	t.Parallel()
	r := &blockingNonCloserReader{
		unblock: make(chan struct{}),
		exited:  make(chan struct{}),
	}
	srv := stdioapi.New(engine.New(engine.Deps{}), "0.2.0-test", "1.0")
	srv.InterruptInput = r.interrupt

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, r, io.Discard)
	}()

	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		r.interrupt()
		t.Fatal("Serve did not return after cancel with InterruptInput")
	}
	select {
	case <-r.exited:
	default:
		t.Fatal("Serve returned before InterruptInput reader goroutine exited")
	}
}
