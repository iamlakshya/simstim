package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestBridgeFeaturesCompleteAndReturnsCopy(t *testing.T) {
	got := BridgeFeatures()
	if len(got) == 0 {
		t.Fatal("BridgeFeatures() returned empty slice")
	}
	for _, spec := range api.BridgeOps() {
		if spec.Feature != "" && !slices.Contains(got, spec.Feature) {
			t.Errorf("BridgeFeatures() missing feature %q for op %q", spec.Feature, spec.Op)
		}
	}
	origFirst := got[0]
	got[0] = "mutated-by-caller"
	if after := BridgeFeatures(); after[0] != origFirst {
		t.Fatalf("mutating BridgeFeatures() mutated package bridgeFeatures: got %q, want %q", after[0], origFirst)
	}
}

func TestBridgeRejectsBadJSONAndAddsDefaultHints(t *testing.T) {
	allOps := []string{
		api.OpNew,
		api.OpDelete,
		api.OpRename,
		api.OpPeek,
		api.OpSend,
		api.OpPorts,
		api.OpFolders,
		api.OpRestore,
		api.OpSetup,
		api.OpDoctorFix,
		api.OpResume,
		api.OpStop,
		api.OpPortGrant,
		api.OpPrune,
		api.OpDebugCollect,
		api.OpDebugRead,
	}
	for _, op := range allOps {
		var out bytes.Buffer
		b := &bridge{w: proto.NewWriter(&out)}
		b.handle(context.Background(), proto.Request{ID: 1, Op: op, Args: json.RawMessage(`{not valid`)})
		f, err := proto.Read(bufio.NewReader(&out))
		if err != nil {
			t.Fatalf("op %s: read reply: %v", op, err)
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatalf("op %s: unmarshal reply: %v", op, err)
		}
		if resp.OK || resp.Error == nil || resp.Error.Code != "bad_request" || resp.Error.Hint == "" {
			t.Errorf("op %s with malformed JSON = %+v, want bad_request with non-empty hint", op, resp)
		}
	}

	// Duplicate-key type mismatch (partial decode) must never execute mutating/session ops.
	badIDType := json.RawMessage(`{"id":"abcd2345","id":123}`)
	for _, op := range []string{api.OpDelete, api.OpRename, api.OpPeek, api.OpSend, api.OpPorts, api.OpResume, api.OpStop, api.OpPortGrant} {
		var out bytes.Buffer
		b := &bridge{w: proto.NewWriter(&out)}
		b.handle(context.Background(), proto.Request{ID: 1, Op: op, Args: badIDType})
		f, err := proto.Read(bufio.NewReader(&out))
		if err != nil {
			t.Fatalf("op %s: read reply: %v", op, err)
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatalf("op %s: unmarshal reply: %v", op, err)
		}
		if resp.OK || resp.Error == nil || resp.Error.Code != "bad_request" || resp.Error.Hint == "" {
			t.Errorf("op %s with bad ID type = %+v, want bad_request with non-empty hint", op, resp)
		}
	}

	// Unmarshalable reply value must produce encode_error rather than OK: true.
	{
		var out bytes.Buffer
		b := &bridge{w: proto.NewWriter(&out)}
		b.reply(2, func() {}, nil)
		f, err := proto.Read(bufio.NewReader(&out))
		if err != nil {
			t.Fatalf("read encode_error reply: %v", err)
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatal(err)
		}
		if resp.OK || resp.Error == nil || resp.Error.Code != "encode_error" || resp.Error.Hint == "" {
			t.Fatalf("unmarshalable reply = %+v, want encode_error with hint", resp)
		}
	}

	// Generic errors and empty-hint UserErrors must always get a fallback hint.
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"plain", errors.New("boom")},
		{"empty_hint_user_error", UserError("not_found", "missing", "")},
	} {
		var out bytes.Buffer
		b := &bridge{w: proto.NewWriter(&out)}
		b.reply(3, nil, tc.err)
		f, err := proto.Read(bufio.NewReader(&out))
		if err != nil {
			t.Fatalf("%s: read reply: %v", tc.name, err)
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatal(err)
		}
		if resp.OK || resp.Error == nil || strings.TrimSpace(resp.Error.Hint) == "" {
			t.Fatalf("%s: reply = %+v, want non-empty Hint", tc.name, resp)
		}
	}

	// Explicit invalid-ID refusals on peek/send/ports carry non-empty hints.
	for _, op := range []string{api.OpPeek, api.OpSend, api.OpPorts} {
		var out bytes.Buffer
		b := &bridge{w: proto.NewWriter(&out)}
		b.handle(context.Background(), proto.Request{ID: 4, Op: op, Args: json.RawMessage(`{"id":"../bad"}`)})
		f, err := proto.Read(bufio.NewReader(&out))
		if err != nil {
			t.Fatalf("%s: read reply: %v", op, err)
		}
		var resp proto.Response
		if err := json.Unmarshal(f.Payload, &resp); err != nil {
			t.Fatal(err)
		}
		if resp.OK || resp.Error == nil || resp.Error.Code != "not_found" || strings.TrimSpace(resp.Error.Hint) == "" {
			t.Fatalf("%s invalid ID = %+v, want not_found with hint", op, resp)
		}
	}
}

type closedPipeWriter struct{}

func (closedPipeWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestBridgeReplyHandlesFrameTooBigAndTransportFailure(t *testing.T) {
	// 1. Oversized reply produces compact response_too_big error instead of silent drop.
	var out bytes.Buffer
	b := &bridge{w: proto.NewWriter(&out)}
	huge := strings.Repeat("x", proto.MaxFrame+1024)
	b.reply(9, huge, nil)
	f, err := proto.Read(bufio.NewReader(&out))
	if err != nil {
		t.Fatalf("read response_too_big frame: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.OK || resp.ID != 9 || resp.Error == nil || resp.Error.Code != "response_too_big" || resp.Error.Hint == "" {
		t.Fatalf("oversized reply = %+v, want response_too_big with hint", resp)
	}

	// 2. Transport write failure cancels the bridge context.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bFail := &bridge{w: proto.NewWriter(closedPipeWriter{}), cancel: cancel}
	bFail.reply(10, api.OKResult{OK: true}, nil)
	if ctx.Err() == nil {
		t.Fatal("transport write failure did not cancel bridge context")
	}

	// 3. trimEntriesToFrameBudget retains the newest entries within budget.
	entries := []api.SessionLogEntry{
		{Source: "holder", Message: strings.Repeat("a", 500)},
		{Source: "holder", Message: strings.Repeat("b", 500)},
		{Source: "holder", Message: strings.Repeat("c", 500)},
	}
	trimmed := trimEntriesToFrameBudget(entries, 1200)
	if len(trimmed) != 2 || trimmed[0].Message[0] != 'b' || trimmed[1].Message[0] != 'c' {
		t.Fatalf("trimmed = %d entries (first=%v), want newest 2 (b, c)", len(trimmed), trimmed)
	}
}

func TestBridgeAttachHandshakeDeadline(t *testing.T) {
	runDir := testhome.TempDir(t, "rt")
	t.Setenv("XDG_RUNTIME_DIR", runDir)
	oldTimeout := bridgeAttachHandshakeTimeout
	bridgeAttachHandshakeTimeout = 80 * time.Millisecond
	t.Cleanup(func() { bridgeAttachHandshakeTimeout = oldTimeout })

	const id = "att23456"
	sock := paths.Socket(id)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen %s: %v", sock, err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			accepted <- c
		}
	}()

	var out bytes.Buffer
	b := &bridge{w: proto.NewWriter(&out)}
	start := time.Now()
	err = b.attach(context.Background(), proto.Attach{Session: id, Cols: 80, Rows: 24})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("attach succeeded against a silent holder")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("attach took %v; want handshake deadline ~80ms", elapsed)
	}
	select {
	case c := <-accepted:
		_ = c.Close()
	default:
	}
}

func TestBridgeConcurrentRequestLimitKeepsPingResponsive(t *testing.T) {
	oldMax := maxBridgeConcurrentRequests
	maxBridgeConcurrentRequests = 1
	t.Cleanup(func() { maxBridgeConcurrentRequests = oldMax })

	// Direct concurrency-cap check: fill the 1 slot and confirm dispatchRequest
	// immediately replies busy without spawning another goroutine.
	var out bytes.Buffer
	b := &bridge{
		w:      proto.NewWriter(&out),
		reqSem: make(chan struct{}, 1),
	}
	b.reqSem <- struct{}{} // occupy sole slot
	payload, _ := json.Marshal(proto.Request{ID: 77, Op: api.OpLs})
	if b.dispatchRequest(context.Background(), payload, bufio.NewReader(bytes.NewReader(nil)), &out) {
		t.Fatal("dispatchRequest returned exit=true for non-streaming op")
	}
	f, err := proto.Read(bufio.NewReader(&out))
	if err != nil {
		t.Fatalf("read busy reply: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.OK || resp.ID != 77 || resp.Error == nil || resp.Error.Code != "busy" || resp.Error.Hint == "" {
		t.Fatalf("saturated dispatch reply = %+v, want busy error with hint", resp)
	}

	// End-to-end RunBridge check: ping/pong still answers immediately on the main loop.
	cliConn, srvConn := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- RunBridge(srvConn, srvConn) }()
	t.Cleanup(func() {
		_ = cliConn.Close()
		_ = srvConn.Close()
		<-done
	})
	br := bufio.NewReader(cliConn)
	bw := proto.NewWriter(cliConn)
	if err := bw.WriteJSON(proto.THello, proto.Hello{
		Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client",
	}); err != nil {
		t.Fatal(err)
	}
	if f, err := proto.Read(br); err != nil || f.Type != proto.THello {
		t.Fatalf("hello: %+v err=%v", f, err)
	}
	if err := bw.Write(proto.TPing, proto.EncodeTime(12345)); err != nil {
		t.Fatal(err)
	}
	if f, err := proto.Read(br); err != nil || f.Type != proto.TPong {
		t.Fatalf("ping reply = %+v err=%v, want TPong", f, err)
	}
}

func TestWatchInputClampsPeriodAndStopsOnEOF(t *testing.T) {
	// Sub-4ns limit must not panic time.NewTicker.
	pr1, pw1 := io.Pipe()
	r1, stop1 := WatchInputWithStop(pr1, 2*time.Nanosecond, func() {})
	stop1()
	_ = pw1.Close()
	_ = pr1.Close()
	_ = r1

	// Normal EOF must stop and join the ticker goroutine so onIdle never fires after EOF.
	pr, pw := io.Pipe()
	var fired atomic.Bool
	r := WatchInput(pr, 40*time.Millisecond, func() { fired.Store(true) })
	_ = pw.Close()
	buf := make([]byte, 8)
	_, err := r.Read(buf)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("Read after close = %v, want io.EOF", err)
	}
	time.Sleep(120 * time.Millisecond)
	if fired.Load() {
		t.Fatal("onIdle fired after input reached EOF")
	}
}
