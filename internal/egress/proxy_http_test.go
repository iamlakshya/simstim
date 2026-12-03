package egress

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPlainHTTPWebSocketUpgradeRelaysClosesAndAudits(t *testing.T) {
	upClosed := make(chan struct{})
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer func() { _ = upLn.Close() }()

	go func() {
		conn, aerr := upLn.Accept()
		if aerr != nil {
			return
		}
		defer func() {
			_ = conn.Close()
			close(upClosed)
		}()
		br := bufio.NewReader(conn)
		if _, rerr := http.ReadRequest(br); rerr != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		// Echo all upgraded stream bytes (even if split across TCP/hijack reads)
		// until client/proxy closes the upgraded stream.
		_, _ = io.Copy(conn, br)
	}()

	eng, err := NewEngine(Config{
		Session: "s/plain-ws",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"ws.example:80"}},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	var (
		auditMu sync.Mutex
		events  []AuditEvent
	)
	dialer := NewSafeDialer(nil, eng)
	dialer.Resolver = staticTestResolver{netip.MustParseAddr("93.184.216.34")}
	dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upLn.Addr().String())
	}
	srv, err := NewServer(ServerOptions{
		Engine: eng,
		Dialer: dialer,
		Audit: func(ev AuditEvent) {
			auditMu.Lock()
			events = append(events, ev)
			auditMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	proxySrv := httptest.NewServer(srv)
	defer proxySrv.Close()

	conn, err := net.DialTimeout("tcp", proxySrv.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	_, err = io.WriteString(conn, "GET http://ws.example/chat HTTP/1.1\r\nHost: ws.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	if err != nil {
		t.Fatalf("write upgrade request: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}

	const msg = "ping-ws"
	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatalf("write ws payload: %v", err)
	}
	echo := make([]byte, len(msg))
	if _, err := io.ReadFull(br, echo); err != nil {
		t.Fatalf("read ws echo: %v", err)
	}
	if string(echo) != msg {
		t.Fatalf("ws echo = %q, want %q", echo, msg)
	}
	_ = conn.Close()

	select {
	case <-upClosed:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream upgraded socket was not closed after client closed")
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		auditMu.Lock()
		nEv := len(events)
		auditMu.Unlock()
		if len(srv.flows.snapshot()) == 0 && nEv > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if leaked := len(srv.flows.snapshot()); leaked != 0 {
		t.Fatalf("leaked %d active flows after WebSocket close", leaked)
	}
	auditMu.Lock()
	defer auditMu.Unlock()
	if len(events) != 1 || events[0].Status != http.StatusSwitchingProtocols || events[0].Up == 0 || events[0].Down == 0 {
		t.Fatalf("audit events = %+v, want 1 101 event with non-zero up/down bytes", events)
	}
}

func TestProxyHTTPMintCapacity502EmitsAuditEvent(t *testing.T) {
	tok1 := fmt.Sprintf("ghp_%036d", 101)
	tok2 := fmt.Sprintf("ghp_%036d", 102)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, tok1+" "+tok2)
	}))
	defer upstream.Close()

	eng, err := NewEngine(Config{
		Session: "s/mint-502",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"bound.example:80"}},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	mint, err := NewMintRegistry()
	if err != nil {
		t.Fatalf("NewMintRegistry: %v", err)
	}
	t.Cleanup(mint.Close)
	mint.maxPerHost = 1
	mint.MarkBoundHost("bound.example")

	var (
		auditMu sync.Mutex
		events  []AuditEvent
	)
	dialer := NewSafeDialer(nil, eng)
	dialer.Resolver = staticTestResolver{netip.MustParseAddr("93.184.216.34")}
	dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
	}
	srv, err := NewServer(ServerOptions{
		Engine: eng,
		Dialer: dialer,
		Mint:   mint,
		Audit: func(ev AuditEvent) {
			auditMu.Lock()
			events = append(events, ev)
			auditMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://bound.example/dump", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d %q, want 502", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), ErrMintCapacityExceeded.Error()) {
		t.Fatalf("body = %q, want %q", rec.Body.String(), ErrMintCapacityExceeded.Error())
	}

	auditMu.Lock()
	defer auditMu.Unlock()
	if len(events) != 1 {
		t.Fatalf("audit events = %+v, want 1 error audit event", events)
	}
	ev := events[0]
	if ev.Status != http.StatusBadGateway || ev.Decision != "error" || !strings.Contains(ev.Why, ErrMintCapacityExceeded.Error()) {
		t.Fatalf("audit event = %+v, want 502 error with ErrMintCapacityExceeded", ev)
	}
	if leaked := len(srv.flows.snapshot()); leaked != 0 {
		t.Fatalf("leaked %d active flows after mint 502", leaked)
	}
}
