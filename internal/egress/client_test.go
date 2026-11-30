package egress

import (
	"bufio"
	"context"
	"encoding/json"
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
}
