package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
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

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

func selfSignedTLSServer(t *testing.T, dnsNames ...string) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	pool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(parsed)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok:" + r.URL.Path))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, pool
}

type auditRecorder struct {
	mu     sync.Mutex
	events []AuditEvent
}

func (a *auditRecorder) add(ev AuditEvent) {
	a.mu.Lock()
	a.events = append(a.events, ev)
	a.mu.Unlock()
}

func (a *auditRecorder) snapshot() []AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]AuditEvent(nil), a.events...)
}

func (a *auditRecorder) waitFor(t *testing.T, pred func(AuditEvent) bool) AuditEvent {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, ev := range a.snapshot() {
			if pred(ev) {
				return ev
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for audit event; got %+v", a.snapshot())
	return AuditEvent{}
}

// startInMemoryEgress wires a Supervisor Client to RunOnConn over an in-memory
// pipe (zero listening TCP/UDP ports!) with injected resolver/dialer.
func startInMemoryEgress(t *testing.T, args StartArgs, res Resolver, dial DialFunc, hostAddrs []netip.Addr) (*Client, *auditRecorder) {
	t.Helper()
	ap, err := NewAddressPolicyWithHosts(hostAddrs)
	if err != nil {
		t.Fatal(err)
	}
	rec := &auditRecorder{}
	supConn, egConn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		sd := &SafeDialer{Addrs: ap, Resolver: res, Dial: dial}
		done <- RunOnConn(ctx, "test-sess", egConn, &ServerOptions{
			Addrs:      ap,
			Dialer:     sd,
			SNITimeout: 2 * time.Second,
		})
	}()

	cli, err := NewClient(ctx, supConn, args, rec.add)
	if err != nil {
		cancel()
		_ = supConn.Close()
		_ = egConn.Close()
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cli.Close()
		<-done
	})
	return cli, rec
}

func proxyClientOverEgress(cli *Client, pool *x509.CertPool) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy: func(*http.Request) (*url.URL, error) {
				return url.Parse("http://egress.local:3128")
			},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return cli.OpenEgress(ctx, StreamHeader{Via: "explicit"})
			},
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
		Timeout: 5 * time.Second,
	}
}

func TestEndToEndConnectAndHTTPThroughLink(t *testing.T) {
	tlsSrv, pool := selfSignedTLSServer(t, "spliced.example", "live.example")
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plain:" + r.URL.Path))
	}))
	t.Cleanup(plainSrv.Close)

	fakePub := ip4(93, 184, 216, 34)
	hostOwn := ip4(203, 0, 113, 9)
	res := &countingResolver{ips: map[string][]netip.Addr{
		"spliced.example": {fakePub},
		"live.example":    {fakePub},
		"plain.example":   {fakePub},
		"imds.example":    {ip4(169, 254, 169, 254)},
		"hostown.example": {hostOwn},
	}}
	var upstreamDials atomic.Int32
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		upstreamDials.Add(1)
		switch addr {
		case "93.184.216.34:443":
			return (&net.Dialer{}).DialContext(ctx, network, tlsSrv.Listener.Addr().String())
		case "93.184.216.34:80":
			return (&net.Dialer{}).DialContext(ctx, network, plainSrv.Listener.Addr().String())
		default:
			return nil, net.UnknownNetworkError("unexpected dial to " + addr)
		}
	}

	policyTOML := `
session = "devbox/auth-fix"
agent = "claude"

[sandbox]
preset = "balanced"

[network]
allow = ["spliced.example", "plain.example:80", "imds.example", "hostown.example"]

[lock]
deny = ["locked.example"]
`
	cli, rec := startInMemoryEgress(t, StartArgs{
		PolicyTOML:     policyTOML,
		ExposedSecrets: map[string]string{"MY_API_KEY": "super-secret-value-123"},
	}, res, dial, []netip.Addr{hostOwn})

	hc := proxyClientOverEgress(cli, pool)

	// 1. Explicit allow permits spliced HTTPS CONNECT to spliced.example with SNI check.
	resp, err := hc.Get("https://spliced.example/left-pad")
	if err != nil {
		t.Fatalf("GET https://spliced.example: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok:/left-pad" {
		t.Fatalf("HTTPS response = %d %q, want 200 ok:/left-pad", resp.StatusCode, body)
	}
	hc.CloseIdleConnections()
	ev := rec.waitFor(t, func(e AuditEvent) bool {
		return e.Host == "spliced.example" && e.Decision == "allow"
	})
	if ev.Mode != "splice" || ev.Up == 0 || ev.Down == 0 || ev.Rule != "allow:spliced.example" {
		t.Errorf("audit event for splice = %+v", ev)
	}

	// 2. Disallowed host gets HTTP 403 with exact grant hint.
	st, err := cli.OpenEgress(context.Background(), StreamHeader{Via: "explicit"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(st, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	rawResp, err := http.ReadResponse(bufio.NewReader(st), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read 403 CONNECT response: %v", err)
	}
	denyBody, _ := io.ReadAll(rawResp.Body)
	_ = rawResp.Body.Close()
	_ = st.Close()
	wantHint := brand.Name + " policy allow example.com --in devbox/auth-fix"
	if rawResp.StatusCode != http.StatusForbidden || !strings.Contains(string(denyBody), wantHint) {
		t.Errorf("denied CONNECT = %d %q, want 403 containing %q", rawResp.StatusCode, denyBody, wantHint)
	}

	// 3. Name resolving to cloud metadata or host's own address gets 403 and zero dials.
	dialsBefore := upstreamDials.Load()
	for _, target := range []string{"imds.example:443", "hostown.example:443", "169.254.169.254:80"} {
		s, err := cli.OpenEgress(context.Background(), StreamHeader{Via: "explicit"})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(s, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
		r, err := http.ReadResponse(bufio.NewReader(s), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("read response for %s: %v", target, err)
		}
		_ = r.Body.Close()
		_ = s.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("CONNECT %s = %d, want 403", target, r.StatusCode)
		}
	}
	if upstreamDials.Load() != dialsBefore {
		t.Errorf("refused IP triggered %d upstream dials, want 0", upstreamDials.Load()-dialsBefore)
	}

	// 4. SNI mismatch and ECH ClientHello on port 443 are refused without dialing upstream.
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"mismatched SNI", buildTestClientHello(t, "evil.example", 0, nil)},
		{"ECH ClientHello", buildTestClientHello(t, "spliced.example", extEncryptedClientHello, []byte{0, 0, 1, 0, 1, 0, 0, 0, 0, 0})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := upstreamDials.Load()
			s, err := cli.OpenEgress(context.Background(), StreamHeader{Via: "explicit"})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.WriteString(s, "CONNECT spliced.example:443 HTTP/1.1\r\nHost: spliced.example:443\r\n\r\n")
			br := bufio.NewReader(s)
			r, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatalf("CONNECT setup: %v", err)
			}
			_ = r.Body.Close()
			if r.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT setup status = %d", r.StatusCode)
			}
			_, _ = s.Write(tc.raw)
			// Expect proxy to close stream without dialing upstream.
			buf := make([]byte, 16)
			_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _ := br.Read(buf)
			_ = s.Close()
			if n != 0 {
				t.Errorf("expected closed connection on %s, read %d bytes", tc.name, n)
			}
			if upstreamDials.Load() != before {
				t.Errorf("%s dialled upstream!", tc.name)
			}
		})
	}

	// 5. Plain HTTP request redacts exposed secret value in path to [NAME] and strips query.
	resp, err = hc.Get("http://plain.example/v1/super-secret-value-123/items?secret=never-logged")
	if err != nil {
		t.Fatalf("GET http://plain.example: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), "plain:") {
		t.Fatalf("plain HTTP response = %d %q", resp.StatusCode, body)
	}
	httpEv := rec.waitFor(t, func(e AuditEvent) bool {
		return e.Host == "plain.example" && e.Mode == "http"
	})
	if httpEv.Path != "/v1/[MY_API_KEY]/items" {
		t.Errorf("redacted audit path = %q, want /v1/[MY_API_KEY]/items", httpEv.Path)
	}
	if strings.Contains(httpEv.Path, "super-secret") || strings.Contains(httpEv.Path, "never-logged") {
		t.Errorf("audit path leaked secret or query: %q", httpEv.Path)
	}

	// 6. Live policy Allow opens live.example, and locked.example stays refused.
	if err := cli.Allow(context.Background(), "locked.example"); err == nil {
		t.Fatal("Allow(locked.example) unexpectedly succeeded")
	}
	if err := cli.Allow(context.Background(), "live.example"); err != nil {
		t.Fatalf("Allow(live.example): %v", err)
	}
	resp, err = hc.Get("https://live.example/after-grant")
	if err != nil {
		t.Fatalf("GET https://live.example after live grant: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("live.example status = %d, want 200", resp.StatusCode)
	}

	// 7. Live policy Deny blocks live.example immediately for new flows.
	if err := cli.Deny(context.Background(), "live.example"); err != nil {
		t.Fatalf("Deny(live.example): %v", err)
	}
	hc.CloseIdleConnections()
	if deniedResp, err := hc.Get("https://live.example/after-deny"); err == nil {
		_ = deniedResp.Body.Close()
		t.Fatal("live.example succeeded after live Deny")
	}
}

func TestTransparentFlowWithSyntheticDNS(t *testing.T) {
	tlsSrv, pool := selfSignedTLSServer(t, "spliced.example")
	fakePub := ip4(93, 184, 216, 34)
	res := &countingResolver{ips: map[string][]netip.Addr{"spliced.example": {fakePub}}}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, tlsSrv.Listener.Addr().String())
	}

	cli, _ := startInMemoryEgress(t, StartArgs{
		PolicyTOML: "[sandbox]\npreset = \"balanced\"\n[network]\nallow = [\"spliced.example\"]\n",
		DNSMode:    DNSModeSynthetic,
	}, res, dial, nil)

	// Resolve spliced.example over a KindDNS stream to get its synthetic IP.
	dnsStream, err := cli.OpenDNS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	q := buildTestDNSQuery(t, 42, "spliced.example.", 1 /* TypeA */)
	hdr := []byte{byte(len(q) >> 8), byte(len(q))}
	_, _ = dnsStream.Write(hdr)
	_, _ = dnsStream.Write(q)
	_ = dnsStream.CloseWrite()
	var rlen [2]byte
	if _, err := io.ReadFull(dnsStream, rlen[:]); err != nil {
		t.Fatal(err)
	}
	rawResp := make([]byte, int(rlen[0])<<8|int(rlen[1]))
	if _, err := io.ReadFull(dnsStream, rawResp); err != nil {
		t.Fatal(err)
	}
	_ = dnsStream.Close()
	_, ans := parseDNSResponse(t, rawResp)
	if len(ans) != 1 {
		t.Fatalf("synthetic DNS answers = %d, want 1", len(ans))
	}
	synthIP := netip.AddrFrom4(ans[0].Body.(*dnsmessage.AResource).A)

	// Open a transparent stream naming that synthetic IP and complete a real TLS GET.
	st, err := cli.OpenEgress(context.Background(), StreamHeader{Via: "transparent", Host: synthIP.String(), Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	tlsConn := tls.Client(st, &tls.Config{ServerName: "spliced.example", RootCAs: pool})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("transparent TLS handshake: %v", err)
	}
	_, _ = io.WriteString(tlsConn, "GET /synth HTTP/1.1\r\nHost: spliced.example\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatalf("read transparent HTTP response: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(b) != "ok:/synth" {
		t.Errorf("transparent response = %q, want ok:/synth", b)
	}
}

func TestRedactorPathTruncationAndUTF8(t *testing.T) {
	r := NewRedactor(map[string]string{
		"SHORT": "abc",
		"LONG":  "abcdef",
	})
	// Longer secret wins over shorter substring.
	if got := r.Path("/p/abcdef/x?token=abc#frag"); got != "/p/[LONG]/x" {
		t.Errorf("Path = %q, want /p/[LONG]/x", got)
	}
	// Truncates at valid UTF-8 boundary under 256 bytes.
	longPath := "/" + strings.Repeat("é", 200)
	got := r.Path(longPath)
	if len(got) > maxAuditPathBytes {
		t.Errorf("len(Path) = %d, want <= %d", len(got), maxAuditPathBytes)
	}
	if !bytes.Equal([]byte(got), []byte(strings.ToValidUTF8(got, ""))) {
		t.Error("truncated path split a UTF-8 rune")
	}
}

func FuzzStreamHeader(f *testing.F) {
	f.Add([]byte(`{"via":"explicit"}`))
	f.Add([]byte(`{"via":"transparent","host":"api.anthropic.com","port":443}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not-json`))
	f.Fuzz(func(_ *testing.T, data []byte) {
		var hdr StreamHeader
		if err := json.Unmarshal(data, &hdr); err == nil {
			_, _ = normalizeHost(hdr.Host)
		}
	})
}

func BenchmarkSplicedSetupAndThroughput(b *testing.B) {
	// Measure spliced setup and throughput through the goproxy egress server
	// over an in-memory link against a local TLS server (spec 12 targets:
	// <= 3 ms setup, >= 200 MiB/s throughput).
	t := &testing.T{}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "bench.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"bench.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		b.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	pool := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(der)
	pool.AddCert(parsed)
	_ = t

	payload := bytes.Repeat([]byte("a"), 1<<20) // 1 MiB
	upSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			_, _ = w.Write(payload)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	upSrv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	upSrv.StartTLS()
	defer upSrv.Close()

	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		b.Fatal(err)
	}
	eng, err := NewEngine(Config{Sandbox: SandboxConfig{Preset: PresetOpen}})
	if err != nil {
		b.Fatal(err)
	}
	res := &countingResolver{ips: map[string][]netip.Addr{"bench.example": {ip4(93, 184, 216, 34)}}}
	sd := &SafeDialer{
		Addrs:    ap,
		Engine:   eng,
		Resolver: res,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upSrv.Listener.Addr().String())
		},
	}
	srv, err := NewServer(ServerOptions{Engine: eng, Addrs: ap, Dialer: sd})
	if err != nil {
		b.Fatal(err)
	}
	proxySrv := httptest.NewServer(srv)
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)

	b.Run("setup", func(b *testing.B) {
		hc := &http.Client{
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(proxyURL),
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{RootCAs: pool},
			},
		}
		b.ResetTimer()
		for range b.N {
			resp, err := hc.Get("https://bench.example/ping")
			if err != nil {
				b.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	})

	b.Run("throughput", func(b *testing.B) {
		hc := &http.Client{
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(proxyURL),
				TLSClientConfig: &tls.Config{RootCAs: pool},
			},
		}
		b.SetBytes(int64(len(payload)))
		b.ResetTimer()
		for range b.N {
			resp, err := hc.Get("https://bench.example/big")
			if err != nil {
				b.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	})
}

func TestNewServerClosesResourcesOnGatewayErrorAndCloseClosesTransports(t *testing.T) {
	t.Parallel()

	// 1. NewGateway failure must clean up already-initialised server resources.
	engErr, err := NewEngine(Config{Sandbox: SandboxConfig{Preset: PresetLocked}})
	if err != nil {
		t.Fatal(err)
	}
	secrets := NewSecretStore()
	if err := secrets.Arm([]BoundCredential{{
		Name:   "ANTHROPIC_API_KEY",
		Route:  "anthropic",
		Header: "x-api-key",
		Value:  api.Secret("sk-ant-leak-check"),
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(ServerOptions{
		Engine:  engErr,
		Secrets: secrets,
		GatewayRoutes: []GatewayRouteConfig{{
			Route:    "bad",
			Upstream: "://invalid-url",
		}},
	}); err == nil {
		t.Fatal("NewServer succeeded with invalid GatewayRoutes, want error")
	}
	if _, stillArmed := secrets.lookupResolved("anthropic"); stillArmed {
		t.Fatal("NewServer left Secrets armed after NewGateway failure")
	}

	// 2. Server.Close must close idle keep-alive sockets in both proxy.Tr and Gateway.
	proxyClosed := make(chan struct{}, 4)
	httpUpstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok-http")
	}))
	httpUpstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			select {
			case proxyClosed <- struct{}{}:
			default:
			}
		}
	}
	httpUpstream.Start()
	defer httpUpstream.Close()

	gwClosed := make(chan struct{}, 4)
	gwUpstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	gwUpstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			select {
			case gwClosed <- struct{}{}:
			default:
			}
		}
	}
	gwUpstream.StartTLS()
	defer gwUpstream.Close()

	eng, err := NewEngine(Config{
		Agent:   "claude",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"plain.example:80"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	gwSecrets := NewSecretStore()
	if err := gwSecrets.Arm([]BoundCredential{{
		Name:   "ANTHROPIC_API_KEY",
		Route:  "anthropic",
		Header: "x-api-key",
		Value:  api.Secret("sk-ant-gw-close"),
	}}); err != nil {
		t.Fatal(err)
	}
	fakePub := netip.AddrFrom4([4]byte{93, 184, 216, 34})
	sd := &SafeDialer{
		Addrs:  ap,
		Engine: eng,
		Resolver: runTestResolver{
			"plain.example":     {fakePub},
			"api.anthropic.com": {fakePub},
		},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasSuffix(addr, ":80") {
				return (&net.Dialer{}).DialContext(ctx, network, httpUpstream.Listener.Addr().String())
			}
			return (&net.Dialer{}).DialContext(ctx, network, gwUpstream.Listener.Addr().String())
		},
	}
	srv, err := NewServer(ServerOptions{
		Engine:  eng,
		Addrs:   ap,
		Dialer:  sd,
		Secrets: gwSecrets,
		GatewayRoutes: []GatewayRouteConfig{{
			Route:    "anthropic",
			Upstream: "https://api.anthropic.com",
		}},
		GatewayTLS: &tls.Config{
			RootCAs:    gwUpstream.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
			ServerName: "example.com",
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Issue one plain HTTP proxy request and one gateway request to populate both idle pools.
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "http://plain.example/hello", nil)
	srv.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("plain proxy status = %d, want 200 (body=%s)", rec1.Code, rec1.Body.String())
	}
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, GatewayPathPrefix+"anthropic/v1/messages", strings.NewReader(`{"model":"claude"}`))
	req2.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("gateway status = %d, want 200 (body=%s)", rec2.Code, rec2.Body.String())
	}

	srv.Close()

	select {
	case <-proxyClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("Server.Close did not close idle connection on proxy.Tr")
	}
	select {
	case <-gwClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("Server.Close did not close idle connection on Gateway transport")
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
