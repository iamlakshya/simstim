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
	defer func() { _ = resp.Body.Close() }()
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

type hookResolver struct {
	fn func(host string) ([]netip.Addr, error)
}

func (r hookResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return r.fn(host)
}

func TestProxyHTTPDirectRefusalPolicyUpdateAndMint502Audit(t *testing.T) {
	t.Parallel()

	// 1. Direct non-proxy fallback carries a Try: hint.
	eng1, err := NewEngine(Config{Sandbox: SandboxConfig{Preset: PresetLocked}})
	if err != nil {
		t.Fatal(err)
	}
	srv1, err := NewServer(ServerOptions{Engine: eng1})
	if err != nil {
		t.Fatal(err)
	}
	defer srv1.Close()
	directProxy := srv1.buildProxy(nil, nil)
	recDirect := httptest.NewRecorder()
	directProxy.ServeHTTP(recDirect, httptest.NewRequest(http.MethodGet, "/direct", nil))
	if recDirect.Code != http.StatusForbidden || !strings.Contains(recDirect.Body.String(), "Try:") {
		t.Fatalf("direct non-proxy = %d %q, want 403 with Try: hint", recDirect.Code, recDirect.Body.String())
	}

	// 2. Policy-update refusal during registerFlow returns a Try: hint and emits an audit event.
	rec := &auditRecorder{}
	eng2, err := NewEngine(Config{
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"race.example:80"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	fakePub := netip.AddrFrom4([4]byte{93, 184, 216, 34})
	sd2 := &SafeDialer{
		Addrs:  ap,
		Engine: eng2,
		Resolver: hookResolver{fn: func(host string) ([]netip.Addr, error) {
			if host == "race.example" {
				// Simulate concurrent policy deny between DecideHTTPForFlow and registerFlow.
				_ = eng2.Deny("race.example")
			}
			return []netip.Addr{fakePub}, nil
		}},
	}
	srv2, err := NewServer(ServerOptions{Engine: eng2, Addrs: ap, Dialer: sd2, Audit: rec.add})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()

	recUpdate := httptest.NewRecorder()
	srv2.ServeHTTP(recUpdate, httptest.NewRequest(http.MethodGet, "http://race.example/item", nil))
	if recUpdate.Code != http.StatusForbidden || !strings.Contains(recUpdate.Body.String(), "Try:") {
		t.Fatalf("policy-update refusal = %d %q, want 403 with Try: hint", recUpdate.Code, recUpdate.Body.String())
	}
	if len(rec.snapshot()) == 0 {
		t.Fatal("policy-update refusal omitted AuditEvent")
	}

	// 3. Mint response scan 502 error emits an error AuditEvent.
	badGzipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "not-valid-gzip-bytes")
	}))
	defer badGzipSrv.Close()

	recMint := &auditRecorder{}
	eng3, err := NewEngine(Config{
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"bound.example:80"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mint, err := NewMintRegistry()
	if err != nil {
		t.Fatal(err)
	}
	mint.MarkBoundHost("bound.example")
	sd3 := &SafeDialer{
		Addrs:    ap,
		Engine:   eng3,
		Resolver: runTestResolver{"bound.example": {fakePub}},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, badGzipSrv.Listener.Addr().String())
		},
	}
	srv3, err := NewServer(ServerOptions{
		Engine: eng3,
		Addrs:  ap,
		Dialer: sd3,
		Mint:   mint,
		Audit:  recMint.add,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv3.Close()

	rec502 := httptest.NewRecorder()
	srv3.ServeHTTP(rec502, httptest.NewRequest(http.MethodGet, "http://bound.example/secret", nil))
	if rec502.Code != http.StatusBadGateway {
		t.Fatalf("bad-gzip mint scan status = %d, want 502 (body=%s)", rec502.Code, rec502.Body.String())
	}
	found502 := false
	for _, ev := range recMint.snapshot() {
		if ev.Host == "bound.example" && ev.Status == http.StatusBadGateway && ev.Decision == "error" {
			found502 = true
			break
		}
	}
	if !found502 {
		t.Fatalf("mint scan 502 omitted error AuditEvent; got %+v", recMint.snapshot())
	}
}

func TestProxyHTTPPlainBodyReadDeadlines(t *testing.T) {
	t.Parallel()
	eng, err := NewEngine(Config{
		Session: "s/plain-deadlines",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{
			Allow: []string{"api.github.com:80", "github.com:80"},
			Deny:  []string{"denied.example:80"},
		},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	srv, err := NewServer(ServerOptions{Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	srv.bodyReadTimeout = 40 * time.Millisecond
	srv.drainBodyTimeout = 40 * time.Millisecond

	proxySrv := httptest.NewServer(srv)
	t.Cleanup(proxySrv.Close)

	for _, tc := range []struct {
		name       string
		rawReq     string
		wantStatus int
	}{
		{
			name:       "service_body_inspection",
			rawReq:     "POST http://api.github.com/graphql HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 64\r\n\r\n",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "service_body_unsupported_encoding",
			rawReq:     "POST http://api.github.com/graphql HTTP/1.1\r\nHost: api.github.com\r\nContent-Encoding: br\r\nContent-Length: 64\r\n\r\n",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "receive_pack_unsupported_encoding",
			rawReq:     "POST http://github.com/org/repo.git/git-receive-pack HTTP/1.1\r\nHost: github.com\r\nContent-Encoding: br\r\nContent-Length: 64\r\n\r\n",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "refusal_drain_small_body",
			rawReq:     "POST http://denied.example/upload HTTP/1.1\r\nHost: denied.example\r\nContent-Length: 64\r\n\r\n",
			wantStatus: http.StatusForbidden,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", proxySrv.Listener.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.WriteString(conn, tc.rawReq); err != nil {
				t.Fatalf("write request headers: %v", err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("ReadResponse (stalled body must time out cleanly): %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
		})
	}
}

func TestProxyHTTPUpgradeEnforcesUploadBudgetAndNilRespHasTryHint(t *testing.T) {
	t.Parallel()

	// 1. Plain-HTTP 101 Switching Protocols upgrade enforces UploadBudget and audits upload_budget.
	upLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	t.Cleanup(func() { _ = upLis.Close() })

	upDone := make(chan int64, 1)
	go func() {
		conn, aerr := upLis.Accept()
		if aerr != nil {
			upDone <- -1
			return
		}
		defer func() { _ = conn.Close() }()
		br := bufio.NewReader(conn)
		for {
			line, rerr := br.ReadString('\n')
			if rerr != nil || line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		n, _ := io.Copy(io.Discard, br)
		upDone <- n
	}()

	rec := &auditRecorder{}
	eng, err := NewEngine(Config{
		Session: "s/ws-budget",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"ws.example:80", "eof.example:80"}},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatalf("NewAddressPolicyWithHosts: %v", err)
	}
	dialer := &SafeDialer{
		Addrs:    ap,
		Engine:   eng,
		Resolver: staticTestResolver{netip.MustParseAddr("93.184.216.34")},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upLis.Addr().String())
		},
	}
	srv, err := NewServer(ServerOptions{
		Engine:       eng,
		Addrs:        ap,
		Dialer:       dialer,
		UploadBudget: NewUploadBudget(16),
		Audit:        rec.add,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	proxySrv := httptest.NewServer(srv)
	t.Cleanup(proxySrv.Close)

	conn, err := net.DialTimeout("tcp", proxySrv.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := io.WriteString(conn, "GET http://ws.example/chat HTTP/1.1\r\nHost: ws.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
		t.Fatalf("write upgrade request: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}

	// Send 64 bytes against a 16-byte upload budget; relay must terminate at 16 bytes.
	_, _ = io.WriteString(conn, strings.Repeat("A", 64))
	received := <-upDone
	if received < 0 || received > 16 {
		t.Fatalf("upstream received %d bytes across upgraded WebSocket, want <= 16", received)
	}
	// Drain until the evicted proxy closes the client socket.
	_, _ = io.Copy(io.Discard, br)

	rec.waitFor(t, func(ev AuditEvent) bool {
		return ev.Host == "ws.example" && ev.Rule == "upload_budget" && ev.Decision == string(ActionDeny)
	})

	// 2. Upstream EOF returns 502 with exactly one Try: hint.
	eofLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen eof upstream: %v", err)
	}
	t.Cleanup(func() { _ = eofLis.Close() })
	go func() {
		if c, aerr := eofLis.Accept(); aerr == nil {
			_ = c.Close()
		}
	}()
	dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, eofLis.Addr().String())
	}
	rec502 := httptest.NewRecorder()
	srv.ServeHTTP(rec502, httptest.NewRequest(http.MethodGet, "http://eof.example/fail", nil))
	if rec502.Code != http.StatusBadGateway {
		t.Fatalf("upstream EOF status = %d, want 502", rec502.Code)
	}
	if got := strings.Count(rec502.Body.String(), "Try:"); got != 1 {
		t.Fatalf("upstream EOF body = %q, want exactly one Try: hint (got %d)", rec502.Body.String(), got)
	}
}
