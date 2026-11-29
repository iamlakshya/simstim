package egress

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func buildLargeGzippedFeed(t *testing.T, targetCompressedBytes int, extra api.FeedRecord) []byte {
	t.Helper()
	// Use deterministic xorshift64* package names so gzip cannot compress the
	// JSON below the 4 MiB proto.MaxFrame threshold (base64 expands by ~1.333x).
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(gw, `{"source":"test","records":[`); err != nil {
		t.Fatal(err)
	}
	firstRec, err := json.Marshal(extra)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Write(firstRec); err != nil {
		t.Fatal(err)
	}
	state := uint64(0x9e3779b97f4a7c15)
	nextU64 := func() uint64 {
		state ^= state >> 12
		state ^= state << 25
		state ^= state >> 27
		return state * 0x2545f4914f6cdd1d
	}
	for i := 0; buf.Len() < targetCompressedBytes; i++ {
		if _, err := fmt.Fprintf(gw, `,{"id":"MAL-2026-%d","ecosystem":"npm","package":"p-%016x%016x%016x","versions":["1.0.0"]}`, i+1, nextU64(), nextU64(), nextU64()); err != nil {
			t.Fatal(err)
		}
		if i%4096 == 4095 {
			if err := gw.Flush(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := io.WriteString(gw, `]}`); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func runEgressStreamRequest(t *testing.T, cl *Client, targetHost, rawPath string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := cl.OpenEgress(ctx, StreamHeader{Via: "explicit"})
	if err != nil {
		t.Fatalf("OpenEgress: %v", err)
	}
	defer func() { _ = st.Close() }()
	_ = st.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := fmt.Fprintf(st, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", targetHost, targetHost); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(st)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	_ = cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", cResp.StatusCode)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM([]byte(cl.CACertPEM())) {
		t.Fatal("failed to parse egress CA PEM")
	}
	tlsConn := tls.Client(st, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: targetHost,
		RootCAs:    caPool,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	defer func() { _ = tlsConn.Close() }()

	if _, err := fmt.Fprintf(tlsConn, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: npm/11.0.0\r\nConnection: close\r\n\r\n", rawPath, targetHost); err != nil {
		t.Fatalf("write GET: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read GET response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(body))
}

func TestEgressLargeHostFeedOverChunkedCtlAndCorruptFallback(t *testing.T) {
	// >3.5 MiB gzipped feed encodes to >4.7 MiB in JSON base64, exceeding
	// proto.MaxFrame (4 MiB) if sent inside a single init frame.
	largeFeed := buildLargeGzippedFeed(t, (3<<20)+(600<<10), api.FeedRecord{
		ID:        "MAL-2026-99999",
		Ecosystem: "npm",
		Package:   "evil-huge-feed",
		Versions:  []string{"9.9.9"},
	})
	if len(largeFeed) <= (3<<20)+(500<<10) {
		t.Fatalf("largeFeed len = %d, want > 3.5 MiB", len(largeFeed))
	}

	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "https://")

	startPair := func(t *testing.T, feed []byte) *Client {
		t.Helper()
		supConn, egConn := net.Pipe()
		ap, err := NewAddressPolicyWithHosts(nil)
		if err != nil {
			t.Fatal(err)
		}
		sd := &SafeDialer{
			Addrs:    ap,
			Resolver: interceptTestResolver{addr: netip.MustParseAddr("198.51.100.10")},
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, upAddr)
			},
		}
		egCtx, egCancel := context.WithCancel(context.Background())
		egDone := make(chan error, 1)
		go func() {
			egDone <- RunOnConn(egCtx, "feedtest", egConn, &ServerOptions{
				Addrs:       ap,
				Dialer:      sd,
				UpstreamTLS: up.Client().Transport.(*http.Transport).TLSClientConfig.Clone(),
				SNITimeout:  2 * time.Second,
			})
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cl, err := NewClient(ctx, supConn, StartArgs{
			Session:    "devbox/feedtest",
			SessionID:  "feedtest",
			PolicyTOML: "[sandbox]\npreset = \"balanced\"\n[network]\nmin_release_age = \"0d\"\n",
			FeedData:   feed,
		}, nil)
		if err != nil {
			egCancel()
			_ = supConn.Close()
			_ = egConn.Close()
			<-egDone
			t.Fatalf("NewClient: %v", err)
		}
		t.Cleanup(func() {
			_ = cl.Close()
			egCancel()
			_ = supConn.Close()
			_ = egConn.Close()
			<-egDone
		})
		return cl
	}

	// 1. Large (>3.5 MiB gzipped) host feed streams in chunks and enforces gate:feed.
	clLarge := startPair(t, largeFeed)
	code, body := runEgressStreamRequest(t, clLarge, "registry.npmjs.org", "/evil-huge-feed/-/evil-huge-feed-9.9.9.tgz")
	if code != http.StatusForbidden || !strings.Contains(body, "MAL-2026-99999") {
		t.Fatalf("large feed download = %d %q, want 403 MAL-2026-99999", code, body)
	}

	// 2. Corrupt host feed bytes fall back cleanly to the built-in feed (no startup brick).
	clCorrupt := startPair(t, []byte("not-a-valid-gzip-or-json-feed"))
	code, body = runEgressStreamRequest(t, clCorrupt, "registry.npmjs.org", "/ytreader/-/ytreader-103.99.99.tgz")
	if code != http.StatusForbidden || !strings.Contains(body, "MAL-2023-1003") {
		t.Fatalf("corrupt feed fallback = %d %q, want 403 built-in MAL-2023-1003", code, body)
	}
}

func TestGoIndexMirrorSerializedSeedPruningAndTruncation(t *testing.T) {
	var curNow atomic.Int64
	baseNow := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	curNow.Store(baseNow.UnixNano())
	nowFn := func() time.Time { return time.Unix(0, curNow.Load()).UTC() }

	var seedHits atomic.Int64
	seedStarted := make(chan struct{})
	releaseSeed := make(chan struct{})
	var seedOnce sync.Once

	idxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/index" {
			n := seedHits.Add(1)
			if n == 1 {
				seedOnce.Do(func() { close(seedStarted) })
				<-releaseSeed
				_, _ = fmt.Fprintf(w, `{"Path":"example.com/recent","Version":"v1.0.0","Timestamp":"%s"}`+"\n",
					baseNow.Add(-24*time.Hour).Format(time.RFC3339Nano))
				return
			}
			// Subsequent refreshes return no new entries.
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	defer idxSrv.Close()

	m := NewGoIndexMirror(GoIndexOptions{
		Transport:       idxSrv.Client().Transport,
		IndexBaseURL:    idxSrv.URL,
		ProxyBaseURL:    idxSrv.URL,
		Now:             nowFn,
		LookupTimeout:   5 * time.Second,
		RefreshInterval: time.Hour,
	})
	defer m.Close()

	// 1. Concurrent first Go downloads serialize seeding -> exactly 1 index walk.
	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, tooYoung, err := m.Check(ctx, "example.com/recent", "example.com/recent", "v1.0.0", "v1.0.0", 7*24*time.Hour)
			if err != nil {
				errs <- err
				return
			}
			if !tooYoung {
				errs <- fmt.Errorf("expected tooYoung=true for 1-day-old module")
			}
		}()
	}
	select {
	case <-seedStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for initial seed request")
	}
	time.Sleep(50 * time.Millisecond)
	close(releaseSeed)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Check error: %v", err)
	}
	if got := seedHits.Load(); got != 1 {
		t.Fatalf("concurrent seed hits = %d, want 1", got)
	}

	// 2. Advancing now by 10 days and running refreshOnce prunes expired entries
	// and advances windowStart.
	key := goIndexKey("example.com/recent", "v1.0.0")
	if _, ok := m.lookup(key); !ok {
		t.Fatal("expected example.com/recent to be present before pruning")
	}
	later := baseNow.Add(10 * 24 * time.Hour)
	curNow.Store(later.UnixNano())
	m.refreshOnce(context.Background())
	if _, ok := m.lookup(key); ok {
		t.Fatal("expected expired Go index entry to be pruned after now advanced by 10 days")
	}
	m.mu.Lock()
	ws := m.windowStart
	m.mu.Unlock()
	if wantWS := later.Add(-7 * 24 * time.Hour); !ws.Equal(wantWS) {
		t.Fatalf("windowStart after refreshOnce = %v, want %v", ws, wantWS)
	}

	// 3. Exhausting maxPages returns an explicit truncation error and does not mark seeded.
	var pageNum atomic.Int64
	truncSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := pageNum.Add(1)
		t0 := baseNow.Add(time.Duration(p) * time.Minute)
		for i := range goIndexPageLimit {
			_, _ = fmt.Fprintf(w, `{"Path":"example.com/p%d/m%d","Version":"v1.0.0","Timestamp":"%s"}`+"\n",
				p, i, t0.Add(time.Duration(i)*time.Millisecond).Format(time.RFC3339Nano))
		}
	}))
	defer truncSrv.Close()

	mTrunc := NewGoIndexMirror(GoIndexOptions{
		Transport:     truncSrv.Client().Transport,
		IndexBaseURL:  truncSrv.URL,
		ProxyBaseURL:  truncSrv.URL,
		Now:           func() time.Time { return baseNow },
		LookupTimeout: 5 * time.Second,
	})
	mTrunc.maxSeedPages = 2
	defer mTrunc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := mTrunc.ensureSeeded(ctx, 7*24*time.Hour); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("ensureSeeded on truncated feed = %v, want truncation error", err)
	}
	mTrunc.mu.Lock()
	wasSeeded := mTrunc.seeded
	mTrunc.mu.Unlock()
	if wasSeeded {
		t.Fatal("mirror marked seeded=true despite hitting maxPages truncation")
	}
}

func TestParseAndGateNPMPercentEncodedPackages(t *testing.T) {
	cases := []struct {
		name      string
		canonPath string
		rawPath   string
		wantOK    bool
		wantPkg   string
		wantVer   string
	}{
		{
			name:      "encoded @ and %2F scoped tarball",
			canonPath: "/@scope/pkg/-/pkg-1.0.0.tgz",
			rawPath:   "/%40scope%2Fpkg/-/pkg-1.0.0.tgz",
			wantOK:    true,
			wantPkg:   "@scope/pkg",
			wantVer:   "1.0.0",
		},
		{
			name:      "encoded @ and %2f lowercase with encoded version",
			canonPath: "/@scope/pkg/-/pkg-1.0.0.tgz",
			rawPath:   "/%40scope%2fpkg/-/pkg-%31.0.0.tgz",
			wantOK:    true,
			wantPkg:   "@scope/pkg",
			wantVer:   "1.0.0",
		},
		{
			name:      "encoded hyphen in unscoped package",
			canonPath: "/left-pad/-/left-pad-1.4.0.tgz",
			rawPath:   "/left%2dpad/-/left-pad-1.4.0.tgz",
			wantOK:    true,
			wantPkg:   "left-pad",
			wantVer:   "1.4.0",
		},
		{
			name:      "scoped tarball with %2d separator",
			canonPath: "/@scope/pkg/-/pkg-1.0.0.tgz",
			rawPath:   "/@scope%2Fpkg/%2d/pkg-1.0.0.tgz",
			wantOK:    true,
			wantPkg:   "@scope/pkg",
			wantVer:   "1.0.0",
		},
		{
			name:      "encoded @ and %2F with uppercase %2D separator",
			canonPath: "/@scope/pkg/-/pkg-1.0.0.tgz",
			rawPath:   "/%40scope%2Fpkg/%2D/pkg-1.0.0.tgz",
			wantOK:    true,
			wantPkg:   "@scope/pkg",
			wantVer:   "1.0.0",
		},
		{
			name:      "scoped tarball with %2F-%2F separator",
			canonPath: "/@scope/pkg/-/pkg-1.0.0.tgz",
			rawPath:   "/@scope%2Fpkg%2F-%2Fpkg-1.0.0.tgz",
			wantOK:    true,
			wantPkg:   "@scope/pkg",
			wantVer:   "1.0.0",
		},
		{
			name:      "scoped tarball with %2d separator and query string",
			canonPath: "/@scope/pkg/-/pkg-1.0.0.tgz",
			rawPath:   "/@scope%2Fpkg/%2d/pkg-1.0.0.tgz?dl=1",
			wantOK:    true,
			wantPkg:   "@scope/pkg",
			wantVer:   "1.0.0",
		},
		{
			name:      "encoded traversal rejected",
			canonPath: "/@scope/.. /-/..-1.0.0.tgz",
			rawPath:   "/%40scope%2f%2e%2e/-/..-1.0.0.tgz",
			wantOK:    false,
		},
		{
			name:      "unscoped slash via %2f rejected",
			canonPath: "/foo/bar/-/bar-1.0.0.tgz",
			rawPath:   "/foo%2fbar/-/bar-1.0.0.tgz",
			wantOK:    false,
		},
		{
			name:      "malformed percent escape rejected",
			canonPath: "/bad/-/bad-1.0.0.tgz",
			rawPath:   "/%zz/-/bad-1.0.0.tgz",
			wantOK:    false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dl, ok := ParsePackageDownload("registry.npmjs.org", tc.canonPath, tc.rawPath)
			if ok != tc.wantOK {
				t.Fatalf("ParsePackageDownload(%q, %q) ok=%v (dl=%+v), want %v", tc.canonPath, tc.rawPath, ok, dl, tc.wantOK)
			}
			if tc.wantOK && (dl.Ecosystem != "npm" || dl.Name != tc.wantPkg || dl.Version != tc.wantVer) {
				t.Fatalf("got %+v, want npm %s@%s", dl, tc.wantPkg, tc.wantVer)
			}
		})
	}

	// End-to-end proxy test verifying /%40scope%2Fpkg/-/pkg-1.0.0.tgz hits gate:feed
	// and /left%2dpad/-/left-pad-1.4.0.tgz hits gate:age.
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	feedIdx := BuildFeedIndex(api.FeedDocument{
		Records: []api.FeedRecord{
			{ID: "MAL-2026-4040", Ecosystem: "npm", Package: "@scope/pkg", Versions: []string{"1.0.0"}},
		},
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "registry.npmjs.org" && r.URL.Path == "/left-pad" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"name":"left-pad","time":{"1.4.0":"%s"}}`, now.Add(-24*time.Hour).Format(time.RFC3339))
			return
		}
		if r.Host == "registry.npmjs.org" && r.URL.Path == "/@scope/fresh" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"name":"@scope/fresh","time":{"1.0.0":"%s"}}`, now.Add(-24*time.Hour).Format(time.RFC3339))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "tarball-ok")
	})
	h := newRegistryTestHarness(t, Config{
		Session: "devbox/enc",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{MinReleaseAge: "7d"},
	}, &RegistryGateOptions{
		Now:  func() time.Time { return now },
		Feed: feedIdx,
	}, handler)
	hc := h.client(t)

	for _, rawURL := range []string{
		"https://registry.npmjs.org/%40scope%2Fpkg/-/pkg-1.0.0.tgz",
		"https://registry.npmjs.org/@scope%2Fpkg/%2d/pkg-1.0.0.tgz",
		"https://registry.npmjs.org/%40scope%2Fpkg/%2D/pkg-1.0.0.tgz",
		"https://registry.npmjs.org/@scope%2Fpkg%2F-%2Fpkg-1.0.0.tgz",
	} {
		code, body := doProxyReq(t, hc, http.MethodGet, rawURL, "npm/11.0.0")
		if code != http.StatusForbidden || !strings.Contains(body, "MAL-2026-4040") {
			t.Fatalf("%s = %d %q, want 403 MAL-2026-4040", rawURL, code, body)
		}
		if ev := h.lastAudit(); ev.Rule != "gate:feed" {
			t.Errorf("%s audit rule = %q, want gate:feed", rawURL, ev.Rule)
		}
	}

	code, body := doProxyReq(t, hc, http.MethodGet, "https://registry.npmjs.org/@scope%2Ffresh/%2d/fresh-1.0.0.tgz", "npm/11.0.0")
	if code != http.StatusForbidden || !strings.Contains(body, "@scope/fresh 1.0.0 is 1 day old") {
		t.Fatalf("encoded @scope/fresh with %%2d = %d %q, want 403 gate:age", code, body)
	}
	if ev := h.lastAudit(); ev.Rule != "gate:age" {
		t.Errorf("encoded @scope/fresh with %%2d audit rule = %q, want gate:age", ev.Rule)
	}

	code, body = doProxyReq(t, hc, http.MethodGet, "https://registry.npmjs.org/left%2dpad/-/left-pad-1.4.0.tgz", "npm/11.0.0")
	if code != http.StatusForbidden || !strings.Contains(body, "left-pad 1.4.0 is 1 day old") {
		t.Fatalf("encoded left-pad = %d %q, want 403 gate:age", code, body)
	}
	if ev := h.lastAudit(); ev.Rule != "gate:age" {
		t.Errorf("encoded left-pad audit rule = %q, want gate:age", ev.Rule)
	}
}
