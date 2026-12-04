package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestAtomicPolicySwapRace(t *testing.T) {
	cfgA := Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Allow:   []string{"alpha.example.com"},
			Deny:    []string{"beta.example.com"},
			Unknown: UnknownDeny,
		},
	}
	cfgB := Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Allow:   []string{"beta.example.com"},
			Deny:    []string{"alpha.example.com"},
			Unknown: UnknownDeny,
		},
	}
	eng, err := NewEngine(cfgA)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	var errCount atomic.Int64

	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				// Each single Decide call must see a self-consistent snapshot
				// (either A or B, never a half-built state).
				da := eng.Decide(Request{Host: "alpha.example.com", Port: 443})
				if da.Action != ActionAllow && da.Action != ActionDeny {
					errCount.Add(1)
				}
				// Verify single snapshot load consistency directly too.
				snap := eng.snap.Load()
				hasAllowA := len(snap.allows) == 1 && snap.allows[0].Host == "alpha.example.com"
				hasDenyB := len(snap.denies) == 1 && snap.denies[0].Host == "beta.example.com"
				hasAllowB := len(snap.allows) == 1 && snap.allows[0].Host == "beta.example.com"
				hasDenyA := len(snap.denies) == 1 && snap.denies[0].Host == "alpha.example.com"
				validA := hasAllowA && hasDenyB
				validB := hasAllowB && hasDenyA
				if !validA && !validB {
					errCount.Add(1)
				}
			}
		}()
	}

	for i := range 300 {
		next := cfgB
		if i%2 == 1 {
			next = cfgA
		}
		if err := eng.Reload(next); err != nil {
			t.Fatalf("Reload %d: %v", i, err)
		}
	}
	stop.Store(true)
	wg.Wait()

	if n := errCount.Load(); n > 0 {
		t.Fatalf("observed %d inconsistent snapshots during atomic swap", n)
	}
}

func TestOpenSplicedFlowClosesOnDenyAndPathRule(t *testing.T) {
	t.Run("deny closes open spliced TCP stream immediately", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		upPort := ln.Addr().(*net.TCPAddr).Port

		upClosed := make(chan struct{}, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 64)
			for {
				n, err := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write(buf[:n])
				}
				if err != nil {
					select {
					case upClosed <- struct{}{}:
					default:
					}
					return
				}
			}
		}()

		eng, err := NewEngine(Config{
			Session: "s1",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Allow: []string{"splice.example:9000"}, Unknown: UnknownDeny},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		addrs, err := NewAddressPolicy()
		if err != nil {
			t.Fatalf("NewAddressPolicy: %v", err)
		}
		dialer := NewSafeDialer(addrs, eng)
		dialer.Resolver = interceptTestResolver{addr: netip.MustParseAddr("198.51.100.20")}
		dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", upPort))
		}
		srv, err := NewServer(ServerOptions{Engine: eng, Addrs: addrs, Dialer: dialer})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		t.Cleanup(srv.Close)
		proxySrv := httptest.NewServer(srv)
		t.Cleanup(proxySrv.Close)

		c, err := net.Dial("tcp", proxySrv.Listener.Addr().String())
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer c.Close()
		_, _ = io.WriteString(c, "CONNECT splice.example:9000 HTTP/1.1\r\nHost: splice.example:9000\r\n\r\n")
		br := bufio.NewReader(c)
		statusLine, err := br.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "200") {
			t.Fatalf("CONNECT status = %q err=%v", statusLine, err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read header: %v", err)
			}
			if line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(c, "ping\n")
		echo, err := br.ReadString('\n')
		if err != nil || echo != "ping\n" {
			t.Fatalf("echo = %q err=%v", echo, err)
		}

		// Deny splice.example: the open spliced stream must close immediately.
		if err := srv.ReloadPolicy(Config{
			Session: "s1",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Deny: []string{"splice.example"}, Unknown: UnknownDeny},
		}); err != nil {
			t.Fatalf("ReloadPolicy: %v", err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := br.ReadByte(); err == nil {
			t.Fatal("expected spliced client connection to close after deny")
		}
		select {
		case <-upClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("expected upstream spliced connection to close after deny")
		}
	})

	t.Run("adding a path rule closes open spliced TLS flow and intercepts next connection", func(t *testing.T) {
		upCA, err := NewSessionCA()
		if err != nil {
			t.Fatalf("NewSessionCA: %v", err)
		}
		t.Cleanup(upCA.Close)

		upSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "%s %s", r.Method, r.URL.Path)
		}))
		upSrv.TLS = &tls.Config{
			MinVersion: tls.VersionTLS12,
			GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
				return upCA.LeafForHost(chi.ServerName)
			},
		}
		upSrv.StartTLS()
		t.Cleanup(upSrv.Close)
		upPort := upSrv.Listener.Addr().(*net.TCPAddr).Port

		eng, err := NewEngine(Config{
			Session: "s1",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Allow: []string{"api.pathswitch.example"}, Unknown: UnknownDeny},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		addrs, err := NewAddressPolicy()
		if err != nil {
			t.Fatalf("NewAddressPolicy: %v", err)
		}
		dialer := NewSafeDialer(addrs, eng)
		dialer.Resolver = interceptTestResolver{addr: netip.MustParseAddr("198.51.100.21")}
		dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", upPort))
		}
		srv, err := NewServer(ServerOptions{
			Engine:      eng,
			Addrs:       addrs,
			Dialer:      dialer,
			UpstreamTLS: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: upCA.CertPool()},
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		t.Cleanup(srv.Close)
		proxySrv := httptest.NewServer(srv)
		t.Cleanup(proxySrv.Close)

		// Establish a spliced TLS tunnel (signed by upstream CA, NOT session CA).
		raw, err := net.Dial("tcp", proxySrv.Listener.Addr().String())
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer raw.Close()
		_, _ = io.WriteString(raw, "CONNECT api.pathswitch.example:443 HTTP/1.1\r\nHost: api.pathswitch.example:443\r\n\r\n")
		br := bufio.NewReader(raw)
		if line, err := br.ReadString('\n'); err != nil || !strings.Contains(line, "200") {
			t.Fatalf("CONNECT = %q err=%v", line, err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read header: %v", err)
			}
			if line == "\r\n" {
				break
			}
		}
		tlsConn := tls.Client(&replayConn{Conn: raw, buf: br}, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: "api.pathswitch.example",
			RootCAs:    upCA.CertPool(),
		})
		if err := tlsConn.Handshake(); err != nil {
			t.Fatalf("spliced TLS handshake: %v", err)
		}
		// Keep the HTTP/1.1 connection alive after one request.
		_, _ = io.WriteString(tlsConn, "GET /anything HTTP/1.1\r\nHost: api.pathswitch.example\r\n\r\n")
		tbr := bufio.NewReader(tlsConn)
		resp, err := http.ReadResponse(tbr, nil)
		if err != nil {
			t.Fatalf("ReadResponse on spliced conn: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		// Now add a path rule for api.pathswitch.example: the open spliced TLS
		// connection must close immediately because the host now requires interception.
		if err := srv.ReloadPolicy(Config{
			Session: "s1",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{
				Allow:   []string{"GET api.pathswitch.example/allowed/*"},
				Unknown: UnknownDeny,
			},
		}); err != nil {
			t.Fatalf("ReloadPolicy: %v", err)
		}
		_ = tlsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := tbr.ReadByte(); err == nil {
			t.Fatal("expected open spliced TLS conn to close when path rule added")
		}

		// Next connection through proxy meets the intercepted path rules (trusting session CA).
		proxyURL, _ := url.Parse(proxySrv.URL)
		cl := &http.Client{
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(proxyURL),
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: srv.CA.CertPool()},
			},
		}
		r1, err := cl.Get("https://api.pathswitch.example/allowed/item")
		if err != nil {
			t.Fatalf("GET /allowed/item: %v", err)
		}
		_ = r1.Body.Close()
		if r1.StatusCode != http.StatusOK {
			t.Fatalf("GET /allowed/item status = %d, want 200", r1.StatusCode)
		}
		r2, err := cl.Post("https://api.pathswitch.example/secret", "text/plain", strings.NewReader("hi"))
		if err != nil {
			t.Fatalf("POST /secret: %v", err)
		}
		_ = r2.Body.Close()
		if r2.StatusCode != http.StatusForbidden {
			t.Fatalf("POST /secret status = %d, want 403", r2.StatusCode)
		}
	})
}

func TestInterceptedSSEUploadAndIdleWebSocketCloseOnPolicyChange(t *testing.T) {
	upCA, err := NewSessionCA()
	if err != nil {
		t.Fatalf("NewSessionCA: %v", err)
	}
	t.Cleanup(upCA.Close)

	uploadStarted := make(chan struct{}, 1)
	uploadAborted := make(chan struct{}, 1)
	wsUpgraded := make(chan struct{}, 1)
	wsClosed := make(chan struct{}, 1)

	upSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: first\n\n")
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			<-r.Context().Done()
		case "/upload":
			buf := make([]byte, 32)
			if _, err := r.Body.Read(buf); err == nil {
				select {
				case uploadStarted <- struct{}{}:
				default:
				}
			}
			_, err := io.Copy(io.Discard, r.Body)
			if err != nil {
				select {
				case uploadAborted <- struct{}{}:
				default:
				}
			}
		case "/ws":
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = rw.Flush()
			select {
			case wsUpgraded <- struct{}{}:
			default:
			}
			// Sit idle until the proxy closes the WebSocket on policy change.
			var b [1]byte
			_, _ = rw.Read(b[:])
			select {
			case wsClosed <- struct{}{}:
			default:
			}
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}
	}))
	upSrv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return upCA.LeafForHost(chi.ServerName)
		},
	}
	upSrv.StartTLS()
	t.Cleanup(upSrv.Close)
	upPort := upSrv.Listener.Addr().(*net.TCPAddr).Port

	baseAllow := []string{
		"GET stream.example/events",
		"POST stream.example/upload",
		"GET stream.example/ws",
		"GET stream.example/keep",
	}
	eng, err := NewEngine(Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: baseAllow, Unknown: UnknownDeny},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	addrs, err := NewAddressPolicy()
	if err != nil {
		t.Fatalf("NewAddressPolicy: %v", err)
	}
	dialer := NewSafeDialer(addrs, eng)
	dialer.Resolver = interceptTestResolver{addr: netip.MustParseAddr("198.51.100.22")}
	dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", upPort))
	}
	srv, err := NewServer(ServerOptions{
		Engine:      eng,
		Addrs:       addrs,
		Dialer:      dialer,
		UpstreamTLS: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: upCA.CertPool()},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	proxySrv := httptest.NewServer(srv)
	t.Cleanup(proxySrv.Close)
	proxyURL, _ := url.Parse(proxySrv.URL)

	newClient := func() *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(proxyURL),
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: srv.CA.CertPool()},
			},
		}
	}

	// 1. SSE response closes immediately when GET /events is denied while host stays allowed.
	sseResp, err := newClient().Get("https://stream.example/events")
	if err != nil {
		t.Fatalf("SSE GET: %v", err)
	}
	defer sseResp.Body.Close()
	sseReader := bufio.NewReader(sseResp.Body)
	firstLine, err := sseReader.ReadString('\n')
	if err != nil || !strings.Contains(firstLine, "first") {
		t.Fatalf("SSE first line = %q err=%v", firstLine, err)
	}
	sseDone := make(chan error, 1)
	go func() {
		_, rerr := io.ReadAll(sseReader)
		sseDone <- rerr
	}()
	if err := srv.ReloadPolicy(Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Allow:   []string{"POST stream.example/upload", "GET stream.example/ws", "GET stream.example/keep"},
			Deny:    []string{"GET stream.example/events"},
			Unknown: UnknownDeny,
		},
	}); err != nil {
		t.Fatalf("ReloadPolicy deny SSE: %v", err)
	}
	select {
	case <-sseDone:
	case <-time.After(2 * time.Second):
		t.Fatal("SSE response did not close after policy denied its path")
	}
	// Host stays allowed on /keep.
	keepResp, err := newClient().Get("https://stream.example/keep")
	if err != nil {
		t.Fatalf("GET /keep after SSE deny: %v", err)
	}
	_ = keepResp.Body.Close()
	if keepResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /keep status = %d, want 200", keepResp.StatusCode)
	}

	// 2. Upload in progress aborts immediately when POST /upload is denied.
	pr, pw := io.Pipe()
	stopUpload := make(chan struct{})
	defer func() {
		close(stopUpload)
		_ = pw.Close()
	}()
	uploadDone := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, "https://stream.example/upload", pr)
		resp, err := newClient().Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		uploadDone <- err
	}()
	go func() {
		for {
			if _, err := io.WriteString(pw, "chunk-payload-data"); err != nil {
				return
			}
			select {
			case <-stopUpload:
				return
			case <-time.After(15 * time.Millisecond):
			}
		}
	}()
	select {
	case <-uploadStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream never received initial upload chunk")
	}
	if err := srv.ReloadPolicy(Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Allow:   []string{"GET stream.example/ws", "GET stream.example/keep"},
			Deny:    []string{"POST stream.example/upload"},
			Unknown: UnknownDeny,
		},
	}); err != nil {
		t.Fatalf("ReloadPolicy deny upload: %v", err)
	}
	select {
	case <-uploadAborted:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream upload did not abort after policy denied POST /upload")
	}
	select {
	case err := <-uploadDone:
		if err == nil {
			t.Fatal("expected upload client request to fail when aborted by policy")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client upload did not finish after policy denied POST /upload")
	}

	// 3. Idle WebSocket closes immediately when GET /ws is denied.
	raw, err := net.Dial("tcp", proxySrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy for ws: %v", err)
	}
	defer raw.Close()
	_, _ = io.WriteString(raw, "CONNECT stream.example:443 HTTP/1.1\r\nHost: stream.example:443\r\n\r\n")
	br := bufio.NewReader(raw)
	if line, err := br.ReadString('\n'); err != nil || !strings.Contains(line, "200") {
		t.Fatalf("ws CONNECT = %q err=%v", line, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("ws CONNECT header: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	wsTLS := tls.Client(&replayConn{Conn: raw, buf: br}, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: "stream.example",
		RootCAs:    srv.CA.CertPool(),
		NextProtos: []string{"http/1.1"},
	})
	if err := wsTLS.Handshake(); err != nil {
		t.Fatalf("ws TLS handshake: %v", err)
	}
	_, _ = io.WriteString(wsTLS, "GET /ws HTTP/1.1\r\nHost: stream.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	wsBR := bufio.NewReader(wsTLS)
	wsStatus, err := wsBR.ReadString('\n')
	if err != nil || !strings.Contains(wsStatus, "101") {
		t.Fatalf("ws upgrade status = %q err=%v", wsStatus, err)
	}
	for {
		line, err := wsBR.ReadString('\n')
		if err != nil {
			t.Fatalf("ws header: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	select {
	case <-wsUpgraded:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream never saw WebSocket upgrade")
	}

	if err := srv.ReloadPolicy(Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Allow:   []string{"GET stream.example/keep"},
			Deny:    []string{"GET stream.example/ws"},
			Unknown: UnknownDeny,
		},
	}); err != nil {
		t.Fatalf("ReloadPolicy deny ws: %v", err)
	}
	_ = wsTLS.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := wsBR.ReadByte(); err == nil {
		t.Fatal("expected idle WebSocket client side to close after policy denied GET /ws")
	}
	select {
	case <-wsClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected idle WebSocket upstream side to close after policy denied GET /ws")
	}
}

func TestHeldRequestResolvesOnReload(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownAsk, Hold: "5s"},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	srv, err := NewServer(ServerOptions{Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	resAllow := make(chan HoldResult, 1)
	go func() {
		resAllow <- srv.Holds.Wait(context.Background(), "allowme.example", 443, false)
	}()
	resDeny := make(chan HoldResult, 1)
	go func() {
		resDeny <- srv.Holds.Wait(context.Background(), "denyme.example", 443, false)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for len(srv.Holds.Snapshot().Held) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := len(srv.Holds.Snapshot().Held); got != 2 {
		t.Fatalf("open holds = %d, want 2", got)
	}

	if err := srv.ReloadPolicy(Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Allow:   []string{"allowme.example"},
			Deny:    []string{"denyme.example"},
			Unknown: UnknownAsk,
			Hold:    "5s",
		},
	}); err != nil {
		t.Fatalf("ReloadPolicy: %v", err)
	}

	select {
	case d := <-resAllow:
		if d.Outcome != HoldAllowed {
			t.Fatalf("allowme hold result = %+v, want HoldAllowed", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("held request for allowme.example did not wake on ReloadPolicy")
	}
	select {
	case d := <-resDeny:
		if d.Outcome != HoldRefused {
			t.Fatalf("denyme hold result = %+v, want HoldRefused", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("held request for denyme.example did not end on ReloadPolicy")
	}
}

func TestRegisterFlowClosesTOCTOUWindow(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"race.example.com"}, Unknown: UnknownDeny},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	srv, err := NewServer(ServerOptions{Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	// Simulate Decide passing before a policy swap happens while dialing upstream.
	if dec := eng.Decide(Request{Host: "race.example.com", Port: 443}); dec.Action != ActionAllow {
		t.Fatalf("initial Decide = %+v, want allow", dec)
	}

	// Policy update denies race.example.com and sweeps active flows BEFORE registerFlow runs.
	if err := srv.ReloadPolicy(Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Deny: []string{"race.example.com"}, Unknown: UnknownDeny},
	}); err != nil {
		t.Fatalf("ReloadPolicy: %v", err)
	}

	c1, c2 := net.Pipe()
	defer c2.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	unreg, ok := srv.registerFlow(&activeFlow{
		kind:    flowSplice,
		host:    "race.example.com",
		port:    443,
		cancel:  cancel,
		closers: []io.Closer{c1},
	})
	defer unreg()
	if ok {
		t.Fatal("registerFlow allowed stale flow after ReloadPolicy denied its host")
	}
	if ctx.Err() == nil {
		t.Fatal("registerFlow did not cancel rejected flow context")
	}
	if got := len(srv.flows.snapshot()); got != 0 {
		t.Fatalf("rejected flow remained registered: %d active flows", got)
	}
	// Also verify spliced flow rejected when host switched to intercept via new path rule.
	if err := srv.ReloadPolicy(Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"GET race.example.com/v1/*"}, Unknown: UnknownDeny},
	}); err != nil {
		t.Fatalf("ReloadPolicy path rule: %v", err)
	}
	_, ok = srv.registerFlow(&activeFlow{kind: flowSplice, host: "race.example.com", port: 443})
	if ok {
		t.Fatal("registerFlow allowed stale splice flow after host became intercepted")
	}

	// One-shot (--once) flow must register when no policy swap happened after
	// consumption, and be rejected if a policy swap occurs before registerFlow.
	if err := eng.AllowOnce("oneshot.example.com:8443", 2); err != nil {
		t.Fatalf("AllowOnce: %v", err)
	}
	onceDec := eng.DecideForFlow(Request{Host: "oneshot.example.com", Port: 8443})
	if onceDec.Action != ActionAllow || !isOneShotDecision(onceDec) {
		t.Fatalf("DecideForFlow once = %+v, want allow once:", onceDec)
	}
	unregOnce, ok := srv.registerFlow(&activeFlow{
		kind: flowSplice, host: "oneshot.example.com", port: 8443,
		oneShot: true, decidedSnap: onceDec.snap,
	})
	if !ok {
		t.Fatal("registerFlow rejected valid one-shot flow on unchanged policy snapshot")
	}
	unregOnce()

	onceDec2 := eng.DecideForFlow(Request{Host: "oneshot.example.com", Port: 8443})
	if onceDec2.Action != ActionAllow || !isOneShotDecision(onceDec2) {
		t.Fatalf("DecideForFlow second once = %+v, want allow once:", onceDec2)
	}
	if err := eng.Deny("oneshot.example.com"); err != nil {
		t.Fatalf("Deny oneshot: %v", err)
	}
	if _, ok := srv.registerFlow(&activeFlow{
		kind: flowSplice, host: "oneshot.example.com", port: 8443,
		oneShot: true, decidedSnap: onceDec2.snap,
	}); ok {
		t.Fatal("registerFlow allowed one-shot flow after Deny swapped policy snapshot")
	}
}

func TestFlowEvictionRechecksResolvedIPs(t *testing.T) {
	upLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	t.Cleanup(func() { _ = upLis.Close() })
	go func() {
		for {
			c, err := upLis.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 64)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						if _, werr := conn.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	lanTrue := true
	lanFalse := false
	resolvedIP := netip.AddrFrom4([4]byte{10, 10, 0, 5})

	var (
		hostMu  sync.Mutex
		hostIPs []netip.Addr
	)
	addrs, err := NewAddressPolicyWithReader(func() ([]netip.Addr, error) {
		hostMu.Lock()
		defer hostMu.Unlock()
		return append([]netip.Addr(nil), hostIPs...), nil
	}, time.Minute)
	if err != nil {
		t.Fatalf("NewAddressPolicyWithReader: %v", err)
	}

	baseCfg := Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetOpen},
		Network: NetworkConfig{
			Allow: []string{"lan.example"},
			LAN:   &lanTrue,
		},
	}
	eng, err := NewEngine(baseCfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	dialer := NewSafeDialer(addrs, eng)
	dialer.Resolver = interceptTestResolver{addr: resolvedIP}
	dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, upLis.Addr().String())
	}
	srv, err := NewServer(ServerOptions{
		Engine: eng,
		Addrs:  addrs,
		Dialer: dialer,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	openLiveFlow := func(t *testing.T) (net.Conn, <-chan struct{}) {
		t.Helper()
		client, server := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.HandleTransparent(context.Background(), server, "lan.example", 8080)
		}()
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(client, "ping"); err != nil {
			t.Fatalf("write ping: %v", err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(client, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("read pong = %q err=%v, want ping", string(buf), err)
		}
		_ = client.SetDeadline(time.Time{})
		return client, done
	}

	assertClosed := func(t *testing.T, client net.Conn, done <-chan struct{}, reason string) {
		t.Helper()
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		one := make([]byte, 1)
		if _, err := client.Read(one); err == nil {
			t.Fatalf("flow remained open after %s", reason)
		} else {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatalf("flow read timed out instead of closing after %s", reason)
			}
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("HandleTransparent did not exit after %s", reason)
		}
		_ = client.Close()
	}

	t.Run("deny resolved IP evicts hostname flow", func(t *testing.T) {
		if err := srv.ReloadPolicy(baseCfg); err != nil {
			t.Fatalf("ReloadPolicy reset: %v", err)
		}
		client, done := openLiveFlow(t)
		cfg := baseCfg
		cfg.Network.Deny = []string{resolvedIP.String()}
		if err := srv.ReloadPolicy(cfg); err != nil {
			t.Fatalf("ReloadPolicy deny IP: %v", err)
		}
		assertClosed(t, client, done, "denying resolved IP")
	})

	t.Run("disabling LAN evicts LAN hostname flow", func(t *testing.T) {
		if err := srv.ReloadPolicy(baseCfg); err != nil {
			t.Fatalf("ReloadPolicy reset: %v", err)
		}
		client, done := openLiveFlow(t)
		cfg := baseCfg
		cfg.Network.LAN = &lanFalse
		if err := srv.ReloadPolicy(cfg); err != nil {
			t.Fatalf("ReloadPolicy lan=false: %v", err)
		}
		assertClosed(t, client, done, "disabling LAN")
	})

	t.Run("host interface refresh evicts newly local IP", func(t *testing.T) {
		if err := srv.ReloadPolicy(baseCfg); err != nil {
			t.Fatalf("ReloadPolicy reset: %v", err)
		}
		client, done := openLiveFlow(t)
		hostMu.Lock()
		hostIPs = []netip.Addr{resolvedIP}
		hostMu.Unlock()
		if err := srv.ReloadPolicy(baseCfg); err != nil {
			t.Fatalf("ReloadPolicy refresh host addrs: %v", err)
		}
		assertClosed(t, client, done, "host gaining resolved IP")
	})
}

// Regression test for R2-7a-codex #1: gateway flow revalidation must re-check
// tool grants and preset requirements during both registration and eviction.
func TestGatewayFlowEvictionRevalidatesToolGrantsAndPreset(t *testing.T) {
	t.Parallel()

	streamStarted := make(chan struct{}, 2)
	streamRelease := make(chan struct{})
	defer close(streamRelease)

	upCA, err := NewSessionCA()
	if err != nil {
		t.Fatalf("NewSessionCA: %v", err)
	}
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: start\n\n")
		if fl != nil {
			fl.Flush()
		}
		select {
		case streamStarted <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-streamRelease:
		}
	}))
	upstream.TLS = upCA.TLSConfigForHost("api.anthropic.com", false)
	upstream.StartTLS()
	defer upstream.Close()

	claudeRoutes := DefaultGatewayRoutes("claude")
	if len(claudeRoutes) == 0 || claudeRoutes[0].Guard == nil {
		t.Fatal("claude default gateway routes missing")
	}

	newEnv := func(t *testing.T, preset Preset, tools []string) (*Server, *httptest.Server) {
		t.Helper()
		eng, err := NewEngine(Config{
			Session: "s-gw-reval",
			Agent:   "claude",
			Sandbox: SandboxConfig{Preset: preset},
			Network: NetworkConfig{Unknown: UnknownDeny},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		if len(tools) > 0 {
			if err := eng.AllowTools("api.anthropic.com", tools); err != nil {
				t.Fatalf("AllowTools: %v", err)
			}
		}
		ap, err := NewAddressPolicyWithHosts(nil)
		if err != nil {
			t.Fatalf("NewAddressPolicyWithHosts: %v", err)
		}
		sd := &SafeDialer{
			Addrs:    ap,
			Engine:   eng,
			Resolver: staticTestResolver{netip.MustParseAddr("93.184.216.34")},
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
			},
		}
		secrets := NewSecretStore()
		t.Cleanup(secrets.Close)
		if err := secrets.Arm([]BoundCredential{{
			Name: "ANTHROPIC_API_KEY", Route: "anthropic",
			Header: "x-api-key", Value: api.Secret("sk-ant-test"),
		}}); err != nil {
			t.Fatalf("Arm: %v", err)
		}
		srv, err := NewServer(ServerOptions{
			Engine:        eng,
			Addrs:         ap,
			Dialer:        sd,
			Secrets:       secrets,
			GatewayRoutes: claudeRoutes,
			GatewayTLS:    &tls.Config{RootCAs: upCA.CertPool()},
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		t.Cleanup(srv.Close)
		ps := httptest.NewServer(srv)
		t.Cleanup(ps.Close)
		return srv, ps
	}

	t.Run("revoking tool grant evicts active gateway SSE stream", func(t *testing.T) {
		srv, ps := newEnv(t, PresetLocked, []string{ToolGrantMCP})
		body := `{"model":"claude","mcp_servers":[{"type":"url","url":"https://mcp.example","name":"m"}]}`
		req, _ := http.NewRequest(http.MethodPost, ps.URL+"/gw/anthropic/v1/messages", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")

		errCh := make(chan error, 1)
		go func() {
			resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
			if err != nil {
				errCh <- err
				return
			}
			_, err = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			errCh <- err
		}()
		select {
		case <-streamStarted:
		case <-time.After(3 * time.Second):
			t.Fatal("gateway stream did not start")
		}

		if err := srv.ReloadPolicy(Config{
			Session: "s-gw-reval",
			Agent:   "claude",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Unknown: UnknownDeny},
		}); err != nil {
			t.Fatalf("ReloadPolicy revoke mcp: %v", err)
		}
		select {
		case <-errCh:
		case <-time.After(2 * time.Second):
			t.Fatal("gateway SSE stream was not evicted after tool:mcp revocation")
		}
	})

	t.Run("tightening preset to locked evicts active web_search SSE stream", func(t *testing.T) {
		srv, ps := newEnv(t, PresetBalanced, nil)
		body := `{"model":"claude","tools":[{"type":"web_search_20250305","name":"web_search"}]}`
		req, _ := http.NewRequest(http.MethodPost, ps.URL+"/gw/anthropic/v1/messages", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")

		errCh := make(chan error, 1)
		go func() {
			resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
			if err != nil {
				errCh <- err
				return
			}
			_, err = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			errCh <- err
		}()
		select {
		case <-streamStarted:
		case <-time.After(3 * time.Second):
			t.Fatal("gateway stream did not start")
		}

		if err := srv.ReloadPolicy(Config{
			Session: "s-gw-reval",
			Agent:   "claude",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Unknown: UnknownDeny},
		}); err != nil {
			t.Fatalf("ReloadPolicy tighten preset: %v", err)
		}
		select {
		case <-errCh:
		case <-time.After(2 * time.Second):
			t.Fatal("gateway web_search SSE stream was not evicted after tightening preset to locked")
		}
	})
}

// Regression test for T0656 #4 and R2-7a-codex #3: CloseDisallowedFlows must
// close idle gateway upstream sockets via Gateway.Close even when zero active
// flows are running.
func TestCloseDisallowedFlowsClosesIdleGatewayConnections(t *testing.T) {
	t.Parallel()

	upCA, err := NewSessionCA()
	if err != nil {
		t.Fatal(err)
	}
	closedCh := make(chan struct{}, 4)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"msg_1"}`)
	}))
	upstream.TLS = upCA.TLSConfigForHost("api.anthropic.com", false)
	upstream.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateClosed {
			select {
			case closedCh <- struct{}{}:
			default:
			}
		}
	}
	upstream.StartTLS()
	defer upstream.Close()

	eng, err := NewEngine(Config{
		Session: "s-gw-idle",
		Agent:   "claude",
		Sandbox: SandboxConfig{Preset: PresetLocked},
	})
	if err != nil {
		t.Fatal(err)
	}
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	sd := &SafeDialer{
		Addrs:    ap,
		Engine:   eng,
		Resolver: staticTestResolver{netip.MustParseAddr("93.184.216.34")},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		},
	}
	secrets := NewSecretStore()
	defer secrets.Close()
	if err := secrets.Arm([]BoundCredential{{
		Name: "ANTHROPIC_API_KEY", Route: "anthropic",
		Header: "x-api-key", Value: api.Secret("sk-ant-idle"),
	}}); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerOptions{
		Engine:        eng,
		Addrs:         ap,
		Dialer:        sd,
		Secrets:       secrets,
		GatewayRoutes: []GatewayRouteConfig{{Route: "anthropic", Upstream: "https://api.anthropic.com"}},
		GatewayTLS:    &tls.Config{RootCAs: upCA.CertPool()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ps := httptest.NewServer(srv)
	defer ps.Close()

	resp, err := (&http.Client{Timeout: 5 * time.Second}).Post(ps.URL+"/gw/anthropic/v1/messages", "application/json", strings.NewReader(`{"model":"claude"}`))
	if err != nil {
		t.Fatalf("gateway POST: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	// Zero active flows remain; CloseDisallowedFlows must still close idle gateway conns.
	if closed := srv.CloseDisallowedFlows(); closed != 0 {
		t.Fatalf("CloseDisallowedFlows closed = %d, want 0 active", closed)
	}
	select {
	case <-closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("idle gateway upstream connection stayed open after CloseDisallowedFlows")
	}
}

func TestFlowEvictionAndRegistrationRecheckPushGrant(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetOpen},
		Network: NetworkConfig{
			Allow:   []string{"github.com"},
			Unknown: UnknownDeny,
		},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if err := eng.AllowPush("github.com/acme/app"); err != nil {
		t.Fatalf("AllowPush: %v", err)
	}
	srv, err := NewServer(ServerOptions{Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	interceptCtx, interceptCancel := context.WithCancel(context.Background())
	defer interceptCancel()
	var interceptEvicted atomic.Bool
	unregIntercept, ok := srv.registerFlow(&activeFlow{
		kind:    flowInterceptReq,
		host:    "github.com",
		port:    443,
		method:  http.MethodPost,
		path:    "/acme/app.git/git-receive-pack",
		cancel:  interceptCancel,
		evicted: &interceptEvicted,
	})
	if !ok {
		t.Fatal("registerFlow rejected allowed intercepted git-receive-pack push")
	}
	defer unregIntercept()

	httpCtx, httpCancel := context.WithCancel(context.Background())
	defer httpCancel()
	unregHTTP, ok := srv.registerFlow(&activeFlow{
		kind:   flowHTTP,
		host:   "github.com",
		port:   80,
		method: http.MethodPost,
		path:   "/acme/app.git/git-receive-pack",
		cancel: httpCancel,
	})
	if !ok {
		t.Fatal("registerFlow rejected allowed HTTP git-receive-pack push")
	}
	defer unregHTTP()

	readCtx, readCancel := context.WithCancel(context.Background())
	defer readCancel()
	unregRead, ok := srv.registerFlow(&activeFlow{
		kind:   flowInterceptReq,
		host:   "github.com",
		port:   443,
		method: http.MethodGet,
		path:   "/acme/app.git/info/refs",
		cancel: readCancel,
	})
	if !ok {
		t.Fatal("registerFlow rejected allowed git info/refs GET")
	}
	defer unregRead()

	// Revoke the push grant while github.com remains allowed.
	if err := eng.DenyPush("github.com/acme/app"); err != nil {
		t.Fatalf("DenyPush: %v", err)
	}
	if closed := srv.CloseDisallowedFlows(); closed != 2 {
		t.Fatalf("CloseDisallowedFlows closed = %d, want 2 (intercept + http push flows)", closed)
	}
	if interceptCtx.Err() == nil || !interceptEvicted.Load() {
		t.Fatal("intercepted git-receive-pack flow was not evicted after DenyPush")
	}
	if httpCtx.Err() == nil {
		t.Fatal("HTTP git-receive-pack flow was not evicted after DenyPush")
	}
	if readCtx.Err() != nil {
		t.Fatal("unaffected GET info/refs flow was evicted after DenyPush")
	}

	// Admission TOCTOU check: registerFlow must reject a new push flow once the grant is gone.
	if _, ok := srv.registerFlow(&activeFlow{
		kind:   flowInterceptReq,
		host:   "github.com",
		port:   443,
		method: http.MethodPost,
		path:   "/acme/app.git/git-receive-pack",
	}); ok {
		t.Fatal("registerFlow admitted git-receive-pack flow after DenyPush")
	}
}
