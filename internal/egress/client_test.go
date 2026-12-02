package egress

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestNewClientReturnsErrorOnMalformedInitResult(t *testing.T) {
	t.Parallel()

	supConn, egConn := net.Pipe()
	defer func() {
		_ = supConn.Close()
		_ = egConn.Close()
	}()

	go func() {
		sess := link.New(egConn, link.Guest, link.Options{Opener: EgressOpener()})
		defer func() { _ = sess.Close() }()
		ctl, err := sess.Accept(context.Background())
		if err != nil {
			return
		}
		defer func() { _ = ctl.Close() }()
		frame, err := proto.Read(bufio.NewReader(ctl))
		if err != nil {
			return
		}
		var req proto.Request
		if err := json.Unmarshal(frame.Payload, &req); err != nil {
			return
		}
		// Send OK=true with a Result that cannot unmarshal into InitResult.
		_ = proto.NewWriter(ctl).WriteJSON(proto.TResponse, proto.Response{
			ID:     req.ID,
			OK:     true,
			Result: json.RawMessage(`"not-an-init-object"`),
		})
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cli, err := NewClient(ctx, supConn, StartArgs{}, nil)
	if err == nil {
		_ = cli.Close()
		t.Fatal("NewClient succeeded on malformed init result, want error")
	}
	if !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("NewClient decode error missing Try: hint: %v", err)
	}
}

func TestClientFailsPendingCallOnMalformedResponseFrame(t *testing.T) {
	t.Parallel()

	supConn, egConn := net.Pipe()
	defer func() {
		_ = supConn.Close()
		_ = egConn.Close()
	}()

	go func() {
		sess := link.New(egConn, link.Guest, link.Options{Opener: EgressOpener()})
		defer func() { _ = sess.Close() }()
		ctl, err := sess.Accept(context.Background())
		if err != nil {
			return
		}
		defer func() { _ = ctl.Close() }()
		br := bufio.NewReader(ctl)
		pw := proto.NewWriter(ctl)

		// 1. Answer init validly.
		frame, err := proto.Read(br)
		if err != nil {
			return
		}
		var req proto.Request
		if err := json.Unmarshal(frame.Payload, &req); err != nil {
			return
		}
		_ = pw.WriteJSON(proto.TResponse, proto.Response{
			ID:     req.ID,
			OK:     true,
			Result: json.RawMessage(`{"ca_cert_pem":"TEST-PEM"}`),
		})

		// 2. For the next request, send an invalid JSON TResponse frame and keep stream open.
		if _, err := proto.Read(br); err != nil {
			return
		}
		_ = pw.Write(proto.TResponse, []byte("{corrupt-json"))
		time.Sleep(2 * time.Second)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cli, err := NewClient(ctx, supConn, StartArgs{}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	callCtx, callCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer callCancel()
	_, err = cli.Status(callCtx)
	if err == nil {
		t.Fatal("Status succeeded after malformed TResponse frame, want error")
	}
	if callCtx.Err() != nil {
		t.Fatalf("Status hung until context timeout instead of failing pending call: %v", err)
	}

	// R2-7a-codex #6: readLoop failure must close the link so Done closes and
	// no further data streams can open against the dead control loop.
	select {
	case <-cli.Done():
	case <-time.After(time.Second):
		t.Fatal("Client.Done() remained open after malformed control response terminated readLoop")
	}
	if st, oerr := cli.OpenDNS(context.Background()); oerr == nil {
		_ = st.Close()
		t.Fatal("OpenDNS succeeded after readLoop failed, want error")
	}
}

// Regression test for R2-7a-codex #5: control-stream writes blocked on
// link-window backpressure must observe context deadlines and cancellation and
// tear down the link so subsequent calls cannot resume on a partial frame.
func TestClientCallRespectsContextDeadlineAndCancelUnderBackpressure(t *testing.T) {
	t.Parallel()

	newBackpressuredClient := func(t *testing.T) (*Client, func()) {
		t.Helper()
		supConn, egConn := net.Pipe()
		peerDone := make(chan struct{})
		releasePeer := make(chan struct{})

		go func() {
			defer close(peerDone)
			sess := link.New(egConn, link.Guest, link.Options{Opener: EgressOpener()})
			defer func() { _ = sess.Close() }()
			ctl, err := sess.Accept(context.Background())
			if err != nil {
				return
			}
			defer func() { _ = ctl.Close() }()
			br := bufio.NewReader(ctl)
			pw := proto.NewWriter(ctl)

			// Answer init cleanly, then stop reading ctl so the stream window fills.
			frame, err := proto.Read(br)
			if err != nil {
				return
			}
			var req proto.Request
			if err := json.Unmarshal(frame.Payload, &req); err != nil {
				return
			}
			_ = pw.WriteJSON(proto.TResponse, proto.Response{
				ID:     req.ID,
				OK:     true,
				Result: json.RawMessage(`{"ca_cert_pem":"TEST-PEM"}`),
			})
			<-releasePeer
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cli, err := NewClient(ctx, supConn, StartArgs{}, nil)
		if err != nil {
			close(releasePeer)
			_ = supConn.Close()
			_ = egConn.Close()
			t.Fatalf("NewClient: %v", err)
		}
		cleanup := func() {
			close(releasePeer)
			_ = cli.Close()
			_ = supConn.Close()
			_ = egConn.Close()
			<-peerDone
		}
		return cli, cleanup
	}

	// Oversized payload (> 256 KiB stream window) forces link.Stream.Write to block.
	bigPolicy := strings.Repeat("# padding\n", 40_000)

	t.Run("context deadline", func(t *testing.T) {
		cli, cleanup := newBackpressuredClient(t)
		defer cleanup()

		callCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := cli.Reload(callCtx, bigPolicy)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Reload err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed > time.Second {
			t.Fatalf("Reload took %v, expected <= 1s under 80ms deadline", elapsed)
		}
		select {
		case <-cli.Done():
		case <-time.After(time.Second):
			t.Fatal("Client.Done() stayed open after interrupted control write")
		}
	})

	t.Run("context cancel", func(t *testing.T) {
		cli, cleanup := newBackpressuredClient(t)
		defer cleanup()

		callCtx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(80*time.Millisecond, cancel)
		start := time.Now()
		err := cli.Reload(callCtx, bigPolicy)
		elapsed := time.Since(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Reload err = %v, want context.Canceled", err)
		}
		if elapsed > time.Second {
			t.Fatalf("Reload took %v, expected <= 1s under 80ms cancel", elapsed)
		}
		select {
		case <-cli.Done():
		case <-time.After(time.Second):
			t.Fatal("Client.Done() stayed open after cancelled control write")
		}
	})
}
