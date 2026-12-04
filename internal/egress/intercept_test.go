package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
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
)

type interceptTestResolver struct {
	addr netip.Addr
}

func (r interceptTestResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{r.addr}, nil
}

type interceptHarness struct {
	upstream     *httptest.Server
	proxySrv     *httptest.Server
	egressSrv    *Server
	engine       *Engine
	upstreamHits atomic.Int64

	auditMu sync.Mutex
	audits  []AuditEvent
}

func newInterceptHarness(t *testing.T, cfg Config, trustUpstream bool) *interceptHarness {
	t.Helper()
	h := &interceptHarness{}
	h.upstream = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				return
			}
		}
		h.upstreamHits.Add(1)
		w.Header().Set("X-Upstream-Proto", r.Proto)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "%s %s", r.Method, r.URL.RequestURI())
	}))
	h.upstream.EnableHTTP2 = true
	h.upstream.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
	}
	// Issue an upstream cert valid for our test domain names so real TLS
	// verification passes without disabling InsecureSkipVerify.
	upCA, err := NewSessionCA()
	if err != nil {
		t.Fatalf("NewSessionCA upstream: %v", err)
	}
	t.Cleanup(upCA.Close)
	h.upstream.TLS.GetCertificate = func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
		name := chi.ServerName
		if name == "" {
			name = "localhost"
		}
		return upCA.LeafForHost(name)
	}
	h.upstream.StartTLS()
	t.Cleanup(h.upstream.Close)

	upAddr := h.upstream.Listener.Addr().(*net.TCPAddr)
	upPort := upAddr.Port

	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	h.engine = eng

	addrs, err := NewAddressPolicy()
	if err != nil {
		t.Fatalf("NewAddressPolicy: %v", err)
	}
	dialer := NewSafeDialer(addrs, eng)
	// Resolve every host to public TEST-NET-2 IP 198.51.100.10 and dial our
	// local TLS upstream on its ephemeral port.
	dialer.Resolver = interceptTestResolver{addr: netip.MustParseAddr("198.51.100.10")}
	dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", upPort))
	}

	var upTLS *tls.Config
	if trustUpstream {
		upTLS = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    upCA.CertPool(),
		}
	} else {
		// Trust an unrelated CA so upstream verification fails closed.
		otherCA, err := NewSessionCA()
		if err != nil {
			t.Fatalf("NewSessionCA untrusted: %v", err)
		}
		t.Cleanup(otherCA.Close)
		upTLS = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    otherCA.CertPool(),
		}
	}

	egSrv, err := NewServer(ServerOptions{
		Engine:      eng,
		Addrs:       addrs,
		Dialer:      dialer,
		UpstreamTLS: upTLS,
		Audit: func(ev AuditEvent) {
			h.auditMu.Lock()
			h.audits = append(h.audits, ev)
			h.auditMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(egSrv.Close)
	h.egressSrv = egSrv

	h.proxySrv = httptest.NewServer(egSrv)
	t.Cleanup(h.proxySrv.Close)
	return h
}

func (h *interceptHarness) client(t *testing.T, forceH2 bool) *http.Client {
	t.Helper()
	proxyURL, err := url.Parse(h.proxySrv.URL)
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    h.egressSrv.CA.CertPool(),
	}
	if forceH2 {
		tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	} else {
		tlsCfg.NextProtos = []string{"http/1.1"}
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   tlsCfg,
		ForceAttemptHTTP2: forceH2,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func (h *interceptHarness) events() []AuditEvent {
	h.auditMu.Lock()
	defer h.auditMu.Unlock()
	return append([]AuditEvent(nil), h.audits...)
}

func TestInterceptRegistryReadOnly(t *testing.T) {
	h := newInterceptHarness(t, Config{
		Session: "devbox/p22",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
	}, true)

	cl := h.client(t, false)

	// GET & HEAD pass (including scoped npm package with %2f).
	for _, tc := range []struct {
		method string
		rawURL string
	}{
		{"GET", "https://registry.npmjs.org/lodash?secret=ignored"},
		{"HEAD", "https://registry.npmjs.org/lodash"},
		{"GET", "https://registry.npmjs.org/@types%2fnode"},
		{"GET", "https://pypi.org/simple/requests/"},
		{"GET", "https://proxy.golang.org/golang.org/x/net/@v/list"},
		{"GET", "https://crates.io/api/v1/crates/serde"},
	} {
		req, err := http.NewRequest(tc.method, tc.rawURL, nil)
		if err != nil {
			t.Fatalf("NewRequest(%s %s): %v", tc.method, tc.rawURL, err)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatalf("Do(%s %s): %v", tc.method, tc.rawURL, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s = %d (%s), want 200", tc.method, tc.rawURL, resp.StatusCode, body)
		}
	}

	hitsBefore := h.upstreamHits.Load()

	// Writes (npm publish, unpublish, token mint, PyPI upload, cargo publish) get 403.
	for _, tc := range []struct {
		method string
		rawURL string
	}{
		{"PUT", "https://registry.npmjs.org/my-pkg"},
		{"POST", "https://registry.npmjs.org/-/npm/v1/tokens"},
		{"DELETE", "https://registry.npmjs.org/my-pkg/-rev/1"},
		{"POST", "https://pypi.org/legacy/"},
		{"PUT", "https://crates.io/api/v1/crates/new"},
	} {
		req, _ := http.NewRequest(tc.method, tc.rawURL, strings.NewReader(`{"name":"my-pkg"}`))
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatalf("Do(%s %s): %v", tc.method, tc.rawURL, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s = %d (%s), want 403", tc.method, tc.rawURL, resp.StatusCode, body)
		}
		if !strings.Contains(string(body), "Try:") {
			t.Fatalf("%s %s 403 body missing Try hint: %q", tc.method, tc.rawURL, body)
		}
	}

	if got := h.upstreamHits.Load(); got != hitsBefore {
		t.Fatalf("refused registry writes reached upstream (%d -> %d)", hitsBefore, got)
	}

	// Verify audit lines record mode:"intercept" and never include query strings.
	var sawAllow, sawDeny bool
	for _, ev := range h.events() {
		if strings.Contains(ev.Path, "secret=ignored") || strings.Contains(ev.Path, "?") {
			t.Fatalf("audit path leaked query string: %+v", ev)
		}
		if ev.Mode == string(ModeIntercept) && ev.Decision == string(ActionAllow) && ev.Host == "registry.npmjs.org" {
			sawAllow = true
		}
		if ev.Mode == string(ModeIntercept) && ev.Decision == string(ActionDeny) && ev.Rule == "class:registry" {
			sawDeny = true
		}
	}
	if !sawAllow || !sawDeny {
		t.Fatalf("missing expected intercept audit events: sawAllow=%v sawDeny=%v", sawAllow, sawDeny)
	}
}

func TestInterceptObjectStoreReadOnlyAndExplicitGrant(t *testing.T) {
	h := newInterceptHarness(t, Config{
		Session: "devbox/s3",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"mybucket.s3.amazonaws.com"}},
	}, true)
	cl := h.client(t, false)

	resp, err := cl.Get("https://mybucket.s3.amazonaws.com/data/item.json")
	if err != nil {
		t.Fatalf("GET s3: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET s3 status = %d, want 200", resp.StatusCode)
	}

	putReq, _ := http.NewRequest(http.MethodPut, "https://mybucket.s3.amazonaws.com/uploads/a.bin", strings.NewReader("data"))
	resp, err = cl.Do(putReq)
	if err != nil {
		t.Fatalf("PUT s3: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("PUT s3 status = %d, want 403", resp.StatusCode)
	}

	// Explicit method+path live grant opens uploads/* while keeping other paths blocked.
	if err := h.engine.Allow("PUT mybucket.s3.amazonaws.com/uploads/*"); err != nil {
		t.Fatalf("Allow scoped PUT: %v", err)
	}
	putOK, _ := http.NewRequest(http.MethodPut, "https://mybucket.s3.amazonaws.com/uploads/a.bin", strings.NewReader("data"))
	resp, err = cl.Do(putOK)
	if err != nil {
		t.Fatalf("PUT s3 granted: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT s3 granted status = %d, want 200", resp.StatusCode)
	}

	putDenied, _ := http.NewRequest(http.MethodPut, "https://mybucket.s3.amazonaws.com/other/a.bin", strings.NewReader("data"))
	resp, err = cl.Do(putDenied)
	if err != nil {
		t.Fatalf("PUT s3 other: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("PUT s3 other status = %d, want 403", resp.StatusCode)
	}
}

func TestInterceptMethodPathRulesAndDenyWins(t *testing.T) {
	h := newInterceptHarness(t, Config{
		Session: "devbox/rules",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Allow: []string{"GET api.example.com/v1/*", "POST api.example.com/v1/items"},
			Deny:  []string{"GET api.example.com/v1/secret"},
		},
		Lock: LockConfig{
			Deny: []string{"DELETE api.example.com/**"},
		},
	}, true)
	cl := h.client(t, false)

	cases := []struct {
		method string
		path   string
		want   int
	}{
		{"GET", "/v1/users", http.StatusOK},
		{"POST", "/v1/items", http.StatusOK},
		{"POST", "/v1/users", http.StatusForbidden},
		{"GET", "/v1/secret", http.StatusForbidden},
		{"GET", "/v2/users", http.StatusForbidden},
		{"DELETE", "/v1/items", http.StatusForbidden},
	}
	for _, tc := range cases {
		req, _ := http.NewRequest(tc.method, "https://api.example.com"+tc.path, nil)
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, resp.StatusCode, tc.want)
		}
	}

	// Lock cannot be overridden by live Allow.
	if err := h.engine.Allow("DELETE api.example.com/v1/items"); !errors.Is(err, ErrPolicyLocked) {
		t.Fatalf("Allow locked DELETE err = %v, want ErrPolicyLocked", err)
	}
}

func TestInterceptHTTP2OverALPN(t *testing.T) {
	h := newInterceptHarness(t, Config{
		Session: "devbox/h2",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
	}, true)

	cl := h.client(t, true)
	resp, err := cl.Get("https://registry.npmjs.org/lodash")
	if err != nil {
		t.Fatalf("H2 GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("negotiated HTTP version = %s, want HTTP/2", resp.Proto)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("H2 GET status = %d, want 200", resp.StatusCode)
	}

	// HTTP/2 PUT (publish) is refused with 403.
	putReq, _ := http.NewRequest(http.MethodPut, "https://registry.npmjs.org/pkg", strings.NewReader("{}"))
	resp, err = cl.Do(putReq)
	if err != nil {
		t.Fatalf("H2 PUT: %v", err)
	}
	_ = resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("H2 PUT = %s %d, want HTTP/2 403", resp.Proto, resp.StatusCode)
	}

	// HTTP/2 request whose :authority differs from SNI is refused with 400.
	tlsConn := dialInterceptTLS(t, h.proxySrv.Listener.Addr().String(), "registry.npmjs.org:443", "registry.npmjs.org", h.egressSrv.CA.CertPool(), []string{"h2"})
	defer tlsConn.Close()
	var h2Protos http.Protocols
	h2Protos.SetHTTP2(true)
	h2Tr := &http.Transport{
		Protocols: &h2Protos,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return tlsConn, nil
		},
	}
	defer h2Tr.CloseIdleConnections()
	badReq, _ := http.NewRequest(http.MethodGet, "https://evil.example/steal", nil)
	badResp, err := h2Tr.RoundTrip(badReq)
	if err != nil {
		t.Fatalf("H2 bad authority RoundTrip: %v", err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("H2 :authority != SNI status = %d, want 400", badResp.StatusCode)
	}
}

func TestInterceptWireSmugglingAndUpstreamTLS(t *testing.T) {
	h := newInterceptHarness(t, Config{
		Session: "devbox/smuggle",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
	}, true)

	proxyAddr := h.proxySrv.Listener.Addr().String()
	pool := h.egressSrv.CA.CertPool()

	cases := []struct {
		name       string
		rawReq     string
		wantStatus int
	}{
		{
			name:       "CL and TE chunked",
			rawReq:     "POST /pkg HTTP/1.1\r\nHost: registry.npmjs.org\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "duplicate Host",
			rawReq:     "GET /pkg HTTP/1.1\r\nHost: registry.npmjs.org\r\nHost: evil.example\r\n\r\n",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "Host differs from SNI",
			rawReq:     "GET /pkg HTTP/1.1\r\nHost: evil.example\r\n\r\n",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "absolute target differs from SNI",
			rawReq:     "GET https://evil.example/pkg HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "query exceeds 8 KiB",
			rawReq:     "GET /pkg?" + strings.Repeat("a", MaxQueryBytes+1) + " HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n",
			wantStatus: http.StatusRequestURITooLong,
		},
		{
			name:       "nested CONNECT",
			rawReq:     "CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tlsConn := dialInterceptTLS(t, proxyAddr, "registry.npmjs.org:443", "registry.npmjs.org", pool, []string{"http/1.1"})
			defer tlsConn.Close()
			if _, err := io.WriteString(tlsConn, tc.rawReq); err != nil {
				t.Fatalf("write raw req: %v", err)
			}
			_ = tlsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
			resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
			if err != nil {
				t.Fatalf("ReadResponse: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
		})
	}
	if hits := h.upstreamHits.Load(); hits != 0 {
		t.Fatalf("smuggling attempts reached upstream (%d hits)", hits)
	}

	// Untrusted upstream certificate must fail closed (502), never skip verification.
	hBadUp := newInterceptHarness(t, Config{
		Session: "devbox/bad-up",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
	}, false)
	resp, err := hBadUp.client(t, false).Get("https://registry.npmjs.org/lodash")
	if err != nil {
		t.Fatalf("GET untrusted upstream: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("untrusted upstream status = %d, want 502", resp.StatusCode)
	}
}

func TestSpliceOnlyListNeverIntercepted(t *testing.T) {
	h := newInterceptHarness(t, Config{
		Session: "devbox/splice",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Allow: []string{"mtls.googleapis.com"},
			Deny:  []string{"DELETE mtls.googleapis.com/*"},
		},
	}, true)

	if !h.engine.IsSpliceOnly("mtls.googleapis.com") {
		t.Fatal("mtls.googleapis.com should be on splice-only list")
	}
	if intercept, why := h.engine.ShouldIntercept("mtls.googleapis.com", 443); intercept || why != "splice_only" {
		t.Fatalf("ShouldIntercept = (%v, %q), want (false, splice_only)", intercept, why)
	}

	// Connecting via CONNECT must NOT trust the session CA — the upstream cert
	// is presented end-to-end (spliced), so trusting only the session CA fails.
	raw, err := net.DialTimeout("tcp", h.proxySrv.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(raw, "CONNECT mtls.googleapis.com:443 HTTP/1.1\r\nHost: mtls.googleapis.com:443\r\n\r\n")
	br := bufio.NewReader(raw)
	connResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT mtls: err=%v", err)
	}
	_ = connResp.Body.Close()
	if connResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT mtls: status=%d, want 200", connResp.StatusCode)
	}
	tlsConn := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: "mtls.googleapis.com",
		RootCAs:    h.egressSrv.CA.CertPool(),
	})
	if err := tlsConn.Handshake(); err == nil {
		t.Fatal("splice-only host was unexpectedly intercepted by session CA")
	}
}

func TestInterceptTransparentMode(t *testing.T) {
	h := newInterceptHarness(t, Config{
		Session: "devbox/transp",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
	}, true)

	c1, c2 := net.Pipe()
	defer c1.Close()
	dl := time.Now().Add(5 * time.Second)
	_ = c1.SetDeadline(dl)
	_ = c2.SetDeadline(dl)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.egressSrv.HandleTransparent(ctx, c2, "registry.npmjs.org", 443)
	}()

	tlsConn := tls.Client(c1, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: "registry.npmjs.org",
		RootCAs:    h.egressSrv.CA.CertPool(),
		NextProtos: []string{"http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("transparent TLS handshake: %v", err)
	}

	_, _ = io.WriteString(tlsConn, "GET /lodash HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n")
	br := bufio.NewReader(tlsConn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("transparent GET resp: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("transparent GET = %d, want 200", resp.StatusCode)
	}

	_, _ = io.WriteString(tlsConn, "PUT /pkg HTTP/1.1\r\nHost: registry.npmjs.org\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
	resp, err = http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("transparent PUT resp: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("transparent PUT = %d, want 403", resp.StatusCode)
	}
	_ = tlsConn.Close()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("HandleTransparent did not exit within timeout")
	}
}

func TestInterceptUpgradeHeaderKeepAliveStillRefusesSmuggling(t *testing.T) {
	h := newInterceptHarness(t, Config{
		Session: "devbox/upgrade-smuggle",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
	}, true)

	tlsConn := dialInterceptTLS(t, h.proxySrv.Listener.Addr().String(), "registry.npmjs.org:443", "registry.npmjs.org", h.egressSrv.CA.CertPool(), []string{"http/1.1"})
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))

	br := bufio.NewReader(tlsConn)
	_, err := io.WriteString(tlsConn, "GET /lodash HTTP/1.1\r\nHost: registry.npmjs.org\r\nUpgrade: foo\r\n\r\n")
	if err != nil {
		t.Fatalf("write req 1: %v", err)
	}
	resp1, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read resp 1: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("req 1 status = %d, want 200", resp1.StatusCode)
	}

	hitsBefore := h.upstreamHits.Load()
	_, err = io.WriteString(tlsConn, "POST /pkg HTTP/1.1\r\nHost: registry.npmjs.org\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	if err != nil {
		t.Fatalf("write smuggled req 2: %v", err)
	}
	resp2, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read resp 2: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("smuggled req 2 after Upgrade header = %d, want 400", resp2.StatusCode)
	}
	if h.upstreamHits.Load() != hitsBefore {
		t.Fatalf("smuggled req 2 reached upstream")
	}
}

func TestInterceptTransparentNon443Port(t *testing.T) {
	h := newInterceptHarness(t, Config{
		Session: "devbox/transp-8443",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Allow: []string{"GET api.example.com:8443/v1/*", "registry.npmjs.org:8443"},
		},
	}, true)

	t.Run("port-scoped HTTP rule enforced over transparent TLS on 8443", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		dl := time.Now().Add(5 * time.Second)
		_ = c1.SetDeadline(dl)
		_ = c2.SetDeadline(dl)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.egressSrv.HandleTransparent(ctx, c2, "api.example.com", 8443)
		}()

		tlsConn := tls.Client(c1, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: "api.example.com",
			RootCAs:    h.egressSrv.CA.CertPool(),
			NextProtos: []string{"http/1.1"},
		})
		if err := tlsConn.Handshake(); err != nil {
			t.Fatalf("transparent :8443 TLS handshake: %v", err)
		}

		_, _ = io.WriteString(tlsConn, "GET /v1/items HTTP/1.1\r\nHost: api.example.com:8443\r\n\r\n")
		br := bufio.NewReader(tlsConn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("GET /v1/items: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/items = %d, want 200", resp.StatusCode)
		}

		_, _ = io.WriteString(tlsConn, "POST /v1/items HTTP/1.1\r\nHost: api.example.com:8443\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
		resp, err = http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("POST /v1/items: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("POST /v1/items = %d, want 403", resp.StatusCode)
		}
		_ = tlsConn.Close()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("HandleTransparent :8443 did not exit")
		}
	})

	t.Run("non-TLS raw TCP on intercepted non-443 port fails closed", func(t *testing.T) {
		hitsBefore := h.upstreamHits.Load()
		c1, c2 := net.Pipe()
		defer c1.Close()
		dl := time.Now().Add(5 * time.Second)
		_ = c1.SetDeadline(dl)
		_ = c2.SetDeadline(dl)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.egressSrv.HandleTransparent(ctx, c2, "registry.npmjs.org", 8443)
		}()

		_, _ = io.WriteString(c1, "PUT /pkg HTTP/1.1\r\nHost: registry.npmjs.org:8443\r\n\r\n")
		buf := make([]byte, 32)
		n, _ := c1.Read(buf)
		if n != 0 {
			t.Fatalf("non-TLS flow on intercepted port unexpectedly received %q", buf[:n])
		}
		_ = c1.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("HandleTransparent non-TLS did not exit")
		}
		if h.upstreamHits.Load() != hitsBefore {
			t.Fatalf("non-TLS flow on intercepted non-443 port bypassed interception and hit upstream")
		}
	})
}

func TestInterceptOverLinkStreamConnectionCloseFlushesResponse(t *testing.T) {
	h := newInterceptHarness(t, Config{
		Session: "devbox/link-close",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
	}, true)

	supConn, egConn := net.Pipe()
	defer supConn.Close()
	defer egConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- RunOnConn(ctx, "link-close", egConn, &ServerOptions{
			Addrs:       h.egressSrv.Addrs,
			Dialer:      h.egressSrv.Dialer,
			UpstreamTLS: h.egressSrv.proxy.Tr.TLSClientConfig,
		})
	}()

	cl, err := NewClient(ctx, supConn, StartArgs{Session: "devbox/link-close"}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() {
		_ = cl.Close()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("RunOnConn did not exit within timeout")
		}
	}()

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(cl.CACertPEM())) {
		t.Fatal("failed to parse session CA PEM")
	}

	// Send 20 consecutive HTTP/1.1 Connection: close requests over link.Stream.
	// crypto/tls.Conn.closeNotify calls SetWriteDeadline(time.Now()) right
	// before Close(); tlsCloseConn must clear it so link.Stream.Close lingers
	// and delivers every HTTP response and close_notify cleanly.
	for i := range 20 {
		st, err := cl.OpenEgress(ctx, StreamHeader{Via: "explicit"})
		if err != nil {
			t.Fatalf("iter %d: OpenEgress: %v", i, err)
		}
		_ = st.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(st, "CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n\r\n"); err != nil {
			_ = st.Close()
			t.Fatalf("iter %d: write CONNECT: %v", i, err)
		}
		br := bufio.NewReader(st)
		connResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = st.Close()
			t.Fatalf("iter %d: read CONNECT: %v", i, err)
		}
		_ = connResp.Body.Close()
		if connResp.StatusCode != http.StatusOK {
			_ = st.Close()
			t.Fatalf("iter %d: CONNECT status = %d, want 200", i, connResp.StatusCode)
		}

		tlsConn := tls.Client(st, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: "registry.npmjs.org",
			RootCAs:    roots,
			NextProtos: []string{"http/1.1"},
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = st.Close()
			t.Fatalf("iter %d: TLS handshake: %v", i, err)
		}
		reqPath := fmt.Sprintf("/pkg-%d", i)
		if _, err := fmt.Fprintf(tlsConn, "GET %s HTTP/1.1\r\nHost: registry.npmjs.org\r\nConnection: close\r\n\r\n", reqPath); err != nil {
			_ = tlsConn.Close()
			t.Fatalf("iter %d: write GET: %v", i, err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
		if err != nil {
			_ = tlsConn.Close()
			t.Fatalf("iter %d: ReadResponse failed (response dropped on TLS close): %v", i, err)
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = tlsConn.Close()
		if readErr != nil {
			t.Fatalf("iter %d: read body: %v", i, readErr)
		}
		if resp.StatusCode != http.StatusOK || string(body) != "GET "+reqPath {
			t.Fatalf("iter %d: got %d %q, want 200 %q", i, resp.StatusCode, string(body), "GET "+reqPath)
		}
	}
}

func dialInterceptTLS(t *testing.T, proxyAddr, authority, sni string, roots *x509.CertPool, nextProtos []string) *tls.Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
	if err != nil {
		_ = raw.Close()
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(raw)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = raw.Close()
		t.Fatalf("CONNECT %s: err=%v", authority, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = raw.Close()
		t.Fatalf("CONNECT %s: status=%d, want 200", authority, resp.StatusCode)
	}
	tlsConn := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: sni,
		RootCAs:    roots,
		NextProtos: nextProtos,
	})
	if err := tlsConn.Handshake(); err != nil {
		_ = raw.Close()
		t.Fatalf("TLS handshake %s: %v", sni, err)
	}
	return tlsConn
}

func TestInterceptedConnRechecksCachedAddrs(t *testing.T) {
	lanTrue := true
	lanFalse := false
	resolvedIP := netip.AddrFrom4([4]byte{10, 10, 0, 9})

	cfg := Config{
		Session: "s-lan-intercept",
		Sandbox: SandboxConfig{Preset: PresetOpen},
		Network: NetworkConfig{
			Allow: []string{"GET lan.example/*"},
			LAN:   &lanTrue,
		},
	}
	h := newInterceptHarness(t, cfg, true)
	h.egressSrv.Dialer.Resolver = interceptTestResolver{addr: resolvedIP}

	proxyAddr := h.proxySrv.Listener.Addr().String()
	conn := dialInterceptTLS(t, proxyAddr, "lan.example:443", "lan.example", h.egressSrv.CA.CertPool(), []string{"http/1.1"})
	defer func() { _ = conn.Close() }()
	br := bufio.NewReader(conn)

	sendReq := func(path string) int {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: lan.example\r\n\r\n", path)
		if err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if status := sendReq("/first"); status != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", status)
	}
	if hits := h.upstreamHits.Load(); hits != 1 {
		t.Fatalf("upstreamHits after first request = %d, want 1", hits)
	}

	// Deny the resolved IP directly on Engine (without closing existing tunnel)
	// so the next request on this keep-alive connection must revalidate initialAddrs.
	if err := h.engine.Deny(resolvedIP.String()); err != nil {
		t.Fatalf("Engine.Deny IP: %v", err)
	}
	if status := sendReq("/second"); status != http.StatusForbidden {
		t.Fatalf("second request after IP deny status = %d, want 403", status)
	}
	if hits := h.upstreamHits.Load(); hits != 1 {
		t.Fatalf("upstreamHits after IP deny = %d, want 1 (must not reach upstream)", hits)
	}
	_ = conn.Close()

	// Reset policy with LAN=true, open an idle keep-alive intercepted tunnel,
	// then reload with LAN=false and verify CloseDisallowedFlows evicts it.
	if err := h.egressSrv.ReloadPolicy(cfg); err != nil {
		t.Fatalf("ReloadPolicy reset: %v", err)
	}
	conn2 := dialInterceptTLS(t, proxyAddr, "lan.example:443", "lan.example", h.egressSrv.CA.CertPool(), []string{"http/1.1"})
	defer func() { _ = conn2.Close() }()
	br2 := bufio.NewReader(conn2)
	_ = conn2.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn2, "GET /keep HTTP/1.1\r\nHost: lan.example\r\n\r\n"); err != nil {
		t.Fatalf("write /keep: %v", err)
	}
	resp3, err := http.ReadResponse(br2, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read /keep: %v", err)
	}
	_, _ = io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("/keep status = %d, want 200", resp3.StatusCode)
	}

	noLAN := cfg
	noLAN.Network.LAN = &lanFalse
	if err := h.egressSrv.ReloadPolicy(noLAN); err != nil {
		t.Fatalf("ReloadPolicy lan=false: %v", err)
	}
	_ = conn2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := br2.ReadByte(); err == nil {
		t.Fatal("idle intercepted tunnel stayed open after ReloadPolicy disabled LAN")
	}
}

func TestBoundHostInterceptWebSocketUpgradeAndSSE(t *testing.T) {
	sseRelease := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-sseRelease:
		default:
			close(sseRelease)
		}
	})

	h := newInterceptHarness(t, Config{
		Session: "s-bound-ws",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Allow:   []string{"bound.example"},
			Unknown: UnknownDeny,
		},
	}, true)
	h.upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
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
			defer func() { _ = conn.Close() }()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			_ = rw.Flush()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			line, err := rw.ReadString('\n')
			if err != nil {
				return
			}
			_, _ = rw.WriteString("echo:" + line)
			_ = rw.Flush()
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: first\n\n")
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-sseRelease:
			case <-r.Context().Done():
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	sentinel, err := h.egressSrv.Mint.RegisterBoundHost(
		[]string{"bound.example"}, "tok", "Authorization", "Bearer %s",
		"ghp_1234567890abcdef1234567890abcdef1234",
	)
	if err != nil {
		t.Fatalf("RegisterBoundHost: %v", err)
	}
	h.engine.RegisterBoundHosts([]string{"bound.example"})

	proxyAddr := h.proxySrv.Listener.Addr().String()

	// 1. WebSocket 101 upgrade on a bound host must neither hang nor strip io.ReadWriteCloser.
	wsConn := dialInterceptTLS(t, proxyAddr, "bound.example:443", "bound.example", h.egressSrv.CA.CertPool(), []string{"http/1.1"})
	defer func() { _ = wsConn.Close() }()
	_ = wsConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = fmt.Fprintf(wsConn, "GET /ws HTTP/1.1\r\nHost: bound.example\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", sentinel)
	if err != nil {
		t.Fatalf("write ws request: %v", err)
	}
	wsBR := bufio.NewReader(wsConn)
	statusLine, err := wsBR.ReadString('\n')
	if err != nil {
		t.Fatalf("read ws status line: %v", err)
	}
	if !strings.Contains(statusLine, "101") {
		t.Fatalf("ws upgrade status = %q, want 101", statusLine)
	}
	for {
		line, err := wsBR.ReadString('\n')
		if err != nil {
			t.Fatalf("read ws header: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	if _, err := io.WriteString(wsConn, "ping-duplex\n"); err != nil {
		t.Fatalf("write ws frame: %v", err)
	}
	reply, err := wsBR.ReadString('\n')
	if err != nil || reply != "echo:ping-duplex\n" {
		t.Fatalf("ws duplex reply = %q err=%v, want %q", reply, err, "echo:ping-duplex\n")
	}

	// 2. SSE streaming response on a bound host must stream before EOF.
	sseConn := dialInterceptTLS(t, proxyAddr, "bound.example:443", "bound.example", h.egressSrv.CA.CertPool(), []string{"http/1.1"})
	defer func() { _ = sseConn.Close() }()
	_ = sseConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = fmt.Fprintf(sseConn, "GET /events HTTP/1.1\r\nHost: bound.example\r\nAuthorization: Bearer %s\r\n\r\n", sentinel)
	if err != nil {
		t.Fatalf("write sse request: %v", err)
	}
	sseBR := bufio.NewReader(sseConn)
	resp, err := http.ReadResponse(sseBR, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read sse response headers: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sse status = %d, want 200", resp.StatusCode)
	}
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || line != "data: first\n" {
		t.Fatalf("sse first event = %q err=%v, want %q", line, err, "data: first\n")
	}
	close(sseRelease)
}

// Regression tests for R2-7a-codex #4 (bounded intercepted body reads on
// HTTP/1.1 and HTTP/2) and T0656 #18 (fallback intercept error Try: hint).
func TestInterceptBodyReadTimeoutAndFallbackTryHint(t *testing.T) {
	t.Run("handleInterceptError fallback carries Try hint", func(t *testing.T) {
		eng, err := NewEngine(Config{Session: "s-hint", Sandbox: SandboxConfig{Preset: PresetLocked}})
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(ServerOptions{Engine: eng})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		srv.handleInterceptError(rec, req, errors.New("boom"))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "Try:") {
			t.Fatalf("fallback error body missing Try: hint: %q", rec.Body.String())
		}
	})

	t.Run("HTTP/1.1 stalled decoy peek and refusal drain time out", func(t *testing.T) {
		eng, err := NewEngine(Config{
			Session: "s-h1-timeout",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Unknown: UnknownDeny},
		})
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(ServerOptions{Engine: eng})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		srv.bodyReadTimeout = 80 * time.Millisecond
		srv.drainBodyTimeout = 80 * time.Millisecond
		srv.Decoys.Register([]DecoyTripwire{{Name: "aws", Values: []string{"AKIA1234567890ABCDEF"}}})

		// 1. Stalled peekRequestBody during decoy inspection.
		c1, c2 := net.Pipe()
		done1 := make(chan struct{})
		go func() {
			defer close(done1)
			srv.serveInterceptHTTPConn(context.Background(), c2, interceptConnConfig{
				host: "example.com", port: 443, idleTimeout: 5 * time.Second,
				handle: func(w http.ResponseWriter, r *http.Request, _ context.CancelFunc) {
					if status, why, blocked := srv.checkRequestDecoy(r, "example.com", 443, string(ModeIntercept), r.Method, "/", true); blocked {
						http.Error(w, why, status)
						return
					}
					w.WriteHeader(http.StatusOK)
				},
			})
		}()
		start := time.Now()
		_ = c1.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c1, "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4096\r\n\r\npartial")
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c1), &http.Request{Method: http.MethodPost})
		if err != nil {
			t.Fatalf("read stalled peek response: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		_ = c1.Close()
		select {
		case <-done1:
		case <-time.After(2 * time.Second):
			t.Fatal("stalled decoy peek handler did not finish")
		}
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("stalled peek status = %d, want 400", resp.StatusCode)
		}
		if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
			t.Fatalf("stalled decoy peek took %v, expected bounded timeout", elapsed)
		}

		// 2. Stalled drainSmallBody on refusal.
		c3, c4 := net.Pipe()
		done2 := make(chan struct{})
		go func() {
			defer close(done2)
			srv.serveInterceptHTTPConn(context.Background(), c4, interceptConnConfig{
				host: "example.com", port: 443, idleTimeout: 5 * time.Second,
				handle: func(w http.ResponseWriter, r *http.Request, _ context.CancelFunc) {
					drainSmallBody(r)
					http.Error(w, "denied", http.StatusForbidden)
				},
			})
		}()
		start2 := time.Now()
		_ = c3.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c3, "POST /denied HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4096\r\n\r\n")
		_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp2, err := http.ReadResponse(bufio.NewReader(c3), &http.Request{Method: http.MethodPost})
		if err != nil {
			t.Fatalf("read stalled drain response: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp2.Body)
		_ = resp2.Body.Close()
		_ = c3.Close()
		select {
		case <-done2:
		case <-time.After(2 * time.Second):
			t.Fatal("stalled drain handler did not finish")
		}
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("stalled drain status = %d, want 403", resp2.StatusCode)
		}
		if elapsed := time.Since(start2); elapsed > 1500*time.Millisecond {
			t.Fatalf("stalled drainSmallBody took %v, expected bounded timeout", elapsed)
		}
	})

	t.Run("HTTP/2 stalled body read times out", func(t *testing.T) {
		eng, err := NewEngine(Config{
			Session: "s-h2-timeout",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Unknown: UnknownDeny},
		})
		if err != nil {
			t.Fatal(err)
		}
		ca, err := NewSessionCA()
		if err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(ServerOptions{Engine: eng, CA: ca})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		srv.bodyReadTimeout = 80 * time.Millisecond
		srv.drainBodyTimeout = 80 * time.Millisecond
		srv.Decoys.Register([]DecoyTripwire{{Name: "aws", Values: []string{"AKIA1234567890ABCDEF"}}})

		c1, c2 := net.Pipe()
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			tlsConn, herr := srv.handshakeInterceptTLS(context.Background(), c2, "h2.example")
			if herr != nil {
				return
			}
			defer func() { _ = tlsConn.Close() }()
			srv.serveInterceptHTTPConn(context.Background(), tlsConn, interceptConnConfig{
				host: "h2.example", port: 443, idleTimeout: 5 * time.Second,
				handle: func(w http.ResponseWriter, r *http.Request, _ context.CancelFunc) {
					if status, why, blocked := srv.checkRequestDecoy(r, "h2.example", 443, string(ModeIntercept), r.Method, "/", true); blocked {
						http.Error(w, why, status)
						return
					}
					w.WriteHeader(http.StatusOK)
				},
			})
		}()

		clientTLS := tls.Client(c1, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: "h2.example",
			RootCAs:    ca.CertPool(),
			NextProtos: []string{"h2"},
		})
		var h2Protos http.Protocols
		h2Protos.SetHTTP2(true)
		tr := &http.Transport{
			Protocols: &h2Protos,
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return clientTLS, nil
			},
		}
		defer tr.CloseIdleConnections()

		pr, pw := io.Pipe()
		defer func() { _ = pw.Close() }()
		start := time.Now()
		req, _ := http.NewRequest(http.MethodPost, "https://h2.example/stalled", pr)
		resp, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("HTTP/2 stalled request failed with transport err: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		_ = pw.Close()
		_ = clientTLS.Close()
		select {
		case <-srvDone:
		case <-time.After(2 * time.Second):
			t.Fatal("HTTP/2 serveInterceptHTTPConn did not finish")
		}
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("HTTP/2 stalled body status = %d, want 400", resp.StatusCode)
		}
		if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
			t.Fatalf("HTTP/2 stalled body took %v, expected bounded timeout", elapsed)
		}
	})
}

type deadlineTrackingResponseWriter struct {
	mu           sync.Mutex
	hdr          http.Header
	deadlineErr  error
	deadlineHits int
}

func (w *deadlineTrackingResponseWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = make(http.Header)
	}
	return w.hdr
}

func (w *deadlineTrackingResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *deadlineTrackingResponseWriter) WriteHeader(int)             {}

func (w *deadlineTrackingResponseWriter) SetReadDeadline(time.Time) error {
	w.mu.Lock()
	w.deadlineHits++
	err := w.deadlineErr
	w.mu.Unlock()
	return err
}

func (w *deadlineTrackingResponseWriter) hits() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.deadlineHits
}

func TestInterceptEarlyUpstreamResponseWithStalledBodyNoRace(t *testing.T) {
	t.Run("early upstream response with stalled POST body", func(t *testing.T) {
		var replyDelay atomic.Int64
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if d := time.Duration(replyDelay.Load()); d > 0 {
				time.Sleep(d)
			}
			// Reply immediately without consuming r.Body so http.Transport's
			// writeLoop remains blocked in boundedBodyReadCloser.Read when
			// ReverseProxy copies response headers onto w.
			w.Header().Set("X-Early-Reply", "yes")
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "unauthorized\n")
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
		}))
		defer upstream.Close()

		eng, err := NewEngine(Config{
			Session: "s-early-reply",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{
				Allow:   []string{"POST api.example.com/early"},
				Unknown: UnknownDeny,
			},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		upAddr := upstream.Listener.Addr().String()
		dialer := NewSafeDialer(nil, eng)
		dialer.Resolver = interceptTestResolver{addr: netip.MustParseAddr("93.184.216.34")}
		dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upAddr)
		}
		ca, err := NewSessionCA()
		if err != nil {
			t.Fatalf("NewSessionCA: %v", err)
		}
		upRoots := x509.NewCertPool()
		upRoots.AddCert(upstream.Certificate())
		srv, err := NewServer(ServerOptions{
			Engine: eng,
			Dialer: dialer,
			CA:     ca,
			UpstreamTLS: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    upRoots,
				ServerName: "127.0.0.1",
			},
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		defer srv.Close()
		srv.bodyReadTimeout = 35 * time.Millisecond
		srv.drainBodyTimeout = 35 * time.Millisecond

		proxySrv := httptest.NewServer(srv)
		defer proxySrv.Close()

		delays := []time.Duration{0, 15 * time.Millisecond, 30 * time.Millisecond, 35 * time.Millisecond, 40 * time.Millisecond}
		for _, delay := range delays {
			replyDelay.Store(int64(delay))
			tlsConn := dialInterceptTLS(t, proxySrv.Listener.Addr().String(), "api.example.com:443", "api.example.com", ca.CertPool(), []string{"http/1.1"})
			_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
			// Send headers claiming a 4 KiB body, then stall without sending body bytes.
			if _, werr := io.WriteString(tlsConn, "POST /early HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 4096\r\n\r\n"); werr != nil {
				_ = tlsConn.Close()
				t.Fatalf("write stalled POST headers (delay=%v): %v", delay, werr)
			}
			resp, rerr := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodPost})
			if rerr == nil {
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusUnauthorized {
					if resp.Header.Get("X-Early-Reply") != "yes" || !strings.Contains(string(body), "unauthorized") {
						_ = tlsConn.Close()
						t.Fatalf("unexpected 401 reply (delay=%v): hdr=%q body=%q", delay, resp.Header.Get("X-Early-Reply"), string(body))
					}
				}
			}
			// Wait briefly past bodyReadTimeout so any background writeLoop unwinds before closing.
			time.Sleep(60 * time.Millisecond)
			_ = tlsConn.Close()
		}
	})

	t.Run("finish prevents post-handler deadline mutation and fallback avoids r.Body race", func(t *testing.T) {
		srv := &Server{bodyReadTimeout: 25 * time.Millisecond, drainBodyTimeout: 25 * time.Millisecond}
		w1 := &deadlineTrackingResponseWriter{}
		pr1, pw1 := io.Pipe()
		defer func() { _ = pw1.Close() }()
		req1 := httptest.NewRequest(http.MethodPost, "https://api.example.com/p", pr1)
		req1, finish1 := srv.attachInterceptBodyControl(w1, req1, nil)
		bc1 := req1.Context().Value(interceptBodyControlKey{}).(*interceptBodyControl)

		stopBeforeFinish := bc1.arm(50 * time.Millisecond)
		beforeHits := w1.hits()
		if beforeHits != 1 {
			t.Fatalf("SetReadDeadline hits before finish = %d, want 1", beforeHits)
		}
		finish1()
		// Late stop, arm, and markDead calls after finish must be no-ops.
		stopBeforeFinish()
		stopAfterFinish := bc1.arm(50 * time.Millisecond)
		stopAfterFinish()
		bc1.markDead()
		if afterHits := w1.hits(); afterHits != beforeHits {
			t.Fatalf("SetReadDeadline mutated after finish: got %d hits, want %d", afterHits, beforeHits)
		}

		// Fallback timer path: SetReadDeadline returns ErrNotSupported.
		// Overwriting r.Body right after withBodyReadDeadline must not race
		// with the fallback timer closing the captured original body.
		w2 := &deadlineTrackingResponseWriter{deadlineErr: http.ErrNotSupported}
		pr2, pw2 := io.Pipe()
		defer func() { _ = pw2.Close() }()
		reading := make(chan struct{})
		req2Body := &notifyReadCloser{
			ReadCloser: pr2,
			onRead:     sync.OnceFunc(func() { close(reading) }),
		}
		var timedOut atomic.Bool
		req2 := httptest.NewRequest(http.MethodPost, "https://api.example.com/p", req2Body)
		req2, finish2 := srv.attachInterceptBodyControl(w2, req2, func() { timedOut.Store(true) })
		defer finish2()
		bc2 := req2.Context().Value(interceptBodyControlKey{}).(*interceptBodyControl)
		firedDone := make(chan struct{})
		var armedDelay atomic.Int64
		bc2.afterFunc = func(d time.Duration, fn func()) func() {
			armedDelay.Store(int64(d))
			go func() {
				defer close(firedDone)
				<-reading
				fn()
			}()
			return func() {}
		}
		withBodyReadDeadline(req2, false, func() {
			_, _ = io.ReadAll(req2.Body)
		})
		req2.Body = io.NopCloser(strings.NewReader("replaced"))
		if !timedOut.Load() {
			t.Fatal("expected fallback timer to invoke onTimeout")
		}
		<-firedDone
		if got := time.Duration(armedDelay.Load()); got != srv.bodyReadTimeout {
			t.Fatalf("fallback timer delay = %v, want %v", got, srv.bodyReadTimeout)
		}
		if got := w2.Header().Get("Connection"); got != "close" {
			t.Fatalf("Connection header after fallback timeout = %q, want close", got)
		}
	})
}

type notifyReadCloser struct {
	io.ReadCloser
	onRead func()
}

func (n *notifyReadCloser) Read(p []byte) (int, error) {
	if n.onRead != nil {
		n.onRead()
	}
	return n.ReadCloser.Read(p)
}

func startUpgradeEchoUpstream(t *testing.T, tlsCfg *tls.Config) (addr string, upBytes *atomic.Int64, closedCh <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var totalUp atomic.Int64
	closed := make(chan struct{}, 4)
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() {
					_ = conn.Close()
					select {
					case closed <- struct{}{}:
					default:
					}
				}()
				br := bufio.NewReader(conn)
				req, rerr := http.ReadRequest(br)
				if rerr != nil {
					return
				}
				_ = req.Body.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
				buf := make([]byte, 512)
				for {
					n, err := br.Read(buf)
					if n > 0 {
						totalUp.Add(int64(n))
						_, _ = conn.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), &totalUp, closed
}

func TestInterceptUpgradeEnforcesUploadBudgetAndAuditsOnClose(t *testing.T) {
	t.Run("intercepted upgrade enforces budget and counts bytes on close", func(t *testing.T) {
		upCA, err := NewSessionCA()
		if err != nil {
			t.Fatalf("NewSessionCA: %v", err)
		}
		t.Cleanup(upCA.Close)
		upTLS := &tls.Config{
			MinVersion: tls.VersionTLS12,
			GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
				return upCA.LeafForHost(chi.ServerName)
			},
		}
		upAddr, upRecv, upClosed := startUpgradeEchoUpstream(t, upTLS)

		eng, err := NewEngine(Config{
			Session: "s/ws-budget",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{
				Allow:   []string{"GET ws.example/chat"},
				Unknown: UnknownDeny,
			},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		ap, err := NewAddressPolicyWithHosts(nil)
		if err != nil {
			t.Fatalf("NewAddressPolicyWithHosts: %v", err)
		}
		sd := &SafeDialer{
			Addrs:    ap,
			Engine:   eng,
			Resolver: interceptTestResolver{addr: netip.MustParseAddr("93.184.216.34")},
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, upAddr)
			},
		}
		ca, err := NewSessionCA()
		if err != nil {
			t.Fatalf("NewSessionCA: %v", err)
		}
		var (
			auditMu sync.Mutex
			events  []AuditEvent
		)
		budget := NewUploadBudget(256)
		srv, err := NewServer(ServerOptions{
			Engine:       eng,
			Addrs:        ap,
			Dialer:       sd,
			CA:           ca,
			UpstreamTLS:  &tls.Config{RootCAs: upCA.CertPool()},
			UploadBudget: budget,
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
		ps := httptest.NewServer(srv)
		defer ps.Close()

		// 1. Clean upgrade within budget: no audit until close, then non-zero up/down.
		conn1 := dialInterceptTLS(t, ps.Listener.Addr().String(), "ws.example:443", "ws.example", ca.CertPool(), []string{"http/1.1"})
		_ = conn1.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn1, "GET /chat HTTP/1.1\r\nHost: ws.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
			t.Fatalf("write upgrade 1: %v", err)
		}
		br1 := bufio.NewReader(conn1)
		resp1, err := http.ReadResponse(br1, nil)
		if err != nil {
			t.Fatalf("read upgrade 1: %v", err)
		}
		if resp1.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status 1 = %d, want 101", resp1.StatusCode)
		}
		const msg1 = "hello-websocket"
		if _, err := io.WriteString(conn1, msg1); err != nil {
			t.Fatalf("write payload 1: %v", err)
		}
		got1 := make([]byte, len(msg1))
		if _, err := io.ReadFull(br1, got1); err != nil {
			t.Fatalf("read echo 1: %v", err)
		}
		if string(got1) != msg1 {
			t.Fatalf("echo 1 = %q, want %q", got1, msg1)
		}
		auditMu.Lock()
		midCount := len(events)
		auditMu.Unlock()
		if midCount != 0 {
			t.Fatalf("audit emitted before upgraded connection closed: %+v", events)
		}
		_ = resp1.Body.Close()
		_ = conn1.Close()
		select {
		case <-upClosed:
		case <-time.After(3 * time.Second):
			t.Fatal("upstream 1 did not close")
		}
		waitForAudit := func(want int) []AuditEvent {
			t.Helper()
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				auditMu.Lock()
				n := len(events)
				cp := append([]AuditEvent(nil), events...)
				auditMu.Unlock()
				if n >= want {
					return cp
				}
				time.Sleep(10 * time.Millisecond)
			}
			auditMu.Lock()
			defer auditMu.Unlock()
			t.Fatalf("timed out waiting for %d audit events, got %+v", want, events)
			return nil
		}
		evs := waitForAudit(1)
		if evs[0].Status != http.StatusSwitchingProtocols || evs[0].Up != int64(len(msg1)) || evs[0].Down != int64(len(msg1)) {
			t.Fatalf("audit[0] = %+v, want status=101 up=%d down=%d", evs[0], len(msg1), len(msg1))
		}
		rem, used, limit, _ := budget.Remaining("ws.example")
		if used != int64(len(msg1)) || rem != limit-used {
			t.Fatalf("budget after conn1: used=%d rem=%d limit=%d, want used=%d", used, rem, limit, len(msg1))
		}

		// 2. Second upgrade exceeding remaining budget must cut off upstream upload at limit.
		conn2 := dialInterceptTLS(t, ps.Listener.Addr().String(), "ws.example:443", "ws.example", ca.CertPool(), []string{"http/1.1"})
		defer func() { _ = conn2.Close() }()
		_ = conn2.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn2, "GET /chat HTTP/1.1\r\nHost: ws.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
			t.Fatalf("write upgrade 2: %v", err)
		}
		br2 := bufio.NewReader(conn2)
		resp2, err := http.ReadResponse(br2, nil)
		if err != nil {
			t.Fatalf("read upgrade 2: %v", err)
		}
		defer func() { _ = resp2.Body.Close() }()
		if resp2.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status 2 = %d, want 101", resp2.StatusCode)
		}
		_, _ = io.WriteString(conn2, strings.Repeat("x", 4096))
		select {
		case <-upClosed:
		case <-time.After(3 * time.Second):
			t.Fatal("upstream 2 was not closed after exceeding upload budget")
		}
		evs = waitForAudit(2)
		if evs[1].Rule != "upload_budget" || evs[1].Decision != string(ActionDeny) {
			t.Fatalf("audit[1] = %+v, want upload_budget deny", evs[1])
		}
		rem, used, limit, _ = budget.Remaining("ws.example")
		if used != 256 || rem != 0 || limit != 256 {
			t.Fatalf("budget after overflow: used=%d rem=%d limit=%d, want 256/0/256", used, rem, limit)
		}
		if gotUp := upRecv.Load(); gotUp > 256 {
			t.Fatalf("upstream received %d bytes across upgrades, want <= 256", gotUp)
		}
	})

	t.Run("plain HTTP upgrade enforces upload budget", func(t *testing.T) {
		upAddr, upRecv, upClosed := startUpgradeEchoUpstream(t, nil)

		eng, err := NewEngine(Config{
			Session: "s/http-ws-budget",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{
				Allow:   []string{"ws.example:80"},
				Unknown: UnknownDeny,
			},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		ap, err := NewAddressPolicyWithHosts(nil)
		if err != nil {
			t.Fatalf("NewAddressPolicyWithHosts: %v", err)
		}
		sd := &SafeDialer{
			Addrs:    ap,
			Engine:   eng,
			Resolver: interceptTestResolver{addr: netip.MustParseAddr("93.184.216.34")},
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, upAddr)
			},
		}
		var (
			auditMu sync.Mutex
			events  []AuditEvent
		)
		budget := NewUploadBudget(256)
		srv, err := NewServer(ServerOptions{
			Engine:       eng,
			Addrs:        ap,
			Dialer:       sd,
			UploadBudget: budget,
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
		ps := httptest.NewServer(srv)
		defer ps.Close()

		conn, err := net.DialTimeout("tcp", ps.Listener.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, "GET http://ws.example/chat HTTP/1.1\r\nHost: ws.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
			t.Fatalf("write upgrade: %v", err)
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
		_, _ = io.WriteString(conn, strings.Repeat("y", 4096))
		select {
		case <-upClosed:
		case <-time.After(3 * time.Second):
			t.Fatal("plain-HTTP upstream upgrade was not closed after exceeding upload budget")
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			auditMu.Lock()
			n := len(events)
			auditMu.Unlock()
			if n > 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		auditMu.Lock()
		evs := append([]AuditEvent(nil), events...)
		auditMu.Unlock()
		if len(evs) == 0 || evs[0].Rule != "upload_budget" || evs[0].Decision != string(ActionDeny) {
			t.Fatalf("audit events = %+v, want upload_budget deny", evs)
		}
		if gotUp := upRecv.Load(); gotUp > 256 {
			t.Fatalf("plain-HTTP upstream received %d bytes, want <= 256", gotUp)
		}
	})
}
