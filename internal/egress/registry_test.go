package egress

import (
	"context"
	"crypto/tls"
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
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/feed"
)

type registryTestHarness struct {
	upstream  *httptest.Server
	proxySrv  *httptest.Server
	egressSrv *Server
	engine    *Engine

	auditMu sync.Mutex
	audits  []AuditEvent
}

func newRegistryTestHarness(t *testing.T, cfg Config, gateOpts *RegistryGateOptions, handler http.Handler) *registryTestHarness {
	t.Helper()
	h := &registryTestHarness{}
	h.upstream = httptest.NewUnstartedServer(handler)
	h.upstream.EnableHTTP2 = true
	h.upstream.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
	}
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

	upPort := h.upstream.Listener.Addr().(*net.TCPAddr).Port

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
	dialer.Resolver = interceptTestResolver{addr: netip.MustParseAddr("198.51.100.10")}
	dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", upPort))
	}

	upTLS := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    upCA.CertPool(),
	}

	egSrv, err := NewServer(ServerOptions{
		Engine:           eng,
		Addrs:            addrs,
		Dialer:           dialer,
		UpstreamTLS:      upTLS,
		RegistryGateOpts: gateOpts,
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

func (h *registryTestHarness) client(t *testing.T) *http.Client {
	t.Helper()
	proxyURL, err := url.Parse(h.proxySrv.URL)
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    h.egressSrv.CA.CertPool(),
			},
		},
	}
}

func (h *registryTestHarness) lastAudit() AuditEvent {
	h.auditMu.Lock()
	defer h.auditMu.Unlock()
	if len(h.audits) == 0 {
		return AuditEvent{}
	}
	return h.audits[len(h.audits)-1]
}

func doProxyReq(t *testing.T, hc *http.Client, method, rawURL, ua string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		t.Fatalf("NewRequest(%s %s): %v", method, rawURL, err)
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("Do(%s %s): %v", method, rawURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b))
}

func TestRegistryGateNPMPublishAgeCachingAndLiveReload(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var packumentHits atomic.Int64
	var scopedHits atomic.Int64

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host == "registry.npmjs.org" && r.URL.Path == "/left-pad":
			if strings.Contains(r.Header.Get("Accept"), "application/json") {
				packumentHits.Add(1)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"name":"left-pad","time":{"created":"2016-01-01T00:00:00Z","modified":"%s","1.3.0":"%s","1.4.0":"%s"}}`,
				now.Add(-48*time.Hour).Format(time.RFC3339),
				now.Add(-30*24*time.Hour).Format(time.RFC3339),
				now.Add(-50*time.Hour).Format(time.RFC3339),
			)
		case r.Host == "registry.npmjs.org" && r.URL.Path == "/@scope/pkg":
			scopedHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"name":"@scope/pkg","time":{"2.0.0":"%s"}}`,
				now.Add(-24*time.Hour).Format(time.RFC3339),
			)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "tarball-ok")
		}
	})

	cfg := Config{
		Session: "devbox/auth-fix",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{MinReleaseAge: "7d"},
	}
	h := newRegistryTestHarness(t, cfg, &RegistryGateOptions{
		Now: func() time.Time { return now },
	}, handler)
	hc := h.client(t)

	// Metadata request passes unchanged without triggering a trusted packument lookup.
	code, _ := doProxyReq(t, hc, http.MethodGet, "https://registry.npmjs.org/left-pad", "npm/11.0.0")
	if code != http.StatusOK {
		t.Fatalf("metadata status = %d, want 200", code)
	}
	if packumentHits.Load() != 0 {
		t.Fatalf("metadata fetch triggered %d trusted packument lookups, want 0", packumentHits.Load())
	}

	// Young tarball (2 days old) is refused with exact spec 7.11 403 line and gate:age audit rule.
	code, body := doProxyReq(t, hc, http.MethodGet, "https://registry.npmjs.org/left-pad/-/left-pad-1.4.0.tgz", "npm/11.0.0")
	if code != http.StatusForbidden {
		t.Fatalf("young npm tarball status = %d, want 403 (body=%q)", code, body)
	}
	wantLine := fmt.Sprintf("%s: left-pad 1.4.0 is 2 days old, and devbox/auth-fix takes versions 7 days old or older. Try: pin an older version, or lower network.min_release_age with %s policy edit", brand.Name, brand.Name)
	if body != wantLine {
		t.Errorf("young npm body =\n  %q\nwant:\n  %q", body, wantLine)
	}
	if ev := h.lastAudit(); ev.Decision != "deny" || ev.Rule != "gate:age" {
		t.Errorf("young npm audit = %+v, want deny gate:age", ev)
	}

	// Older tarball (30 days old) passes and reuses the 10m cached packument.
	code, body = doProxyReq(t, hc, http.MethodGet, "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", "npm/11.0.0")
	if code != http.StatusOK || body != "tarball-ok" {
		t.Fatalf("old npm tarball = %d %q, want 200 tarball-ok", code, body)
	}
	if packumentHits.Load() != 1 {
		t.Errorf("packument hits = %d, want 1 (cached)", packumentHits.Load())
	}

	// Scoped package tarball (both plain and %2f-encoded) is refused with gate:age.
	for _, u := range []string{
		"https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz",
		"https://registry.npmjs.org/@scope%2fpkg/-/pkg-2.0.0.tgz",
	} {
		code, body = doProxyReq(t, hc, http.MethodGet, u, "npm/11.0.0")
		if code != http.StatusForbidden || !strings.Contains(body, "@scope/pkg 2.0.0 is 1 day old") {
			t.Errorf("scoped %s = %d %q, want 403 gate:age", u, code, body)
		}
	}
	if scopedHits.Load() != 1 {
		t.Errorf("scoped packument hits = %d, want 1 (cached across plain and %%2f paths)", scopedHits.Load())
	}

	// Lowering network.min_release_age via Engine.Reload reaches the gate at once.
	cfg.Network.MinReleaseAge = "1d"
	if err := h.engine.Reload(cfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	code, body = doProxyReq(t, hc, http.MethodGet, "https://registry.npmjs.org/left-pad/-/left-pad-1.4.0.tgz", "npm/11.0.0")
	if code != http.StatusOK || body != "tarball-ok" {
		t.Fatalf("after Reload(1d), 2-day-old tarball = %d %q, want 200 tarball-ok", code, body)
	}
}

func TestRegistryGatePyPIPerFileUploadTime(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var simpleHits atomic.Int64

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "pypi.org" && r.URL.Path == "/simple/demo-pkg/" {
			if !strings.Contains(r.Header.Get("Accept"), "application/vnd.pypi.simple.v1+json") {
				t.Errorf("PyPI lookup Accept = %q, want simple v1+json", r.Header.Get("Accept"))
			}
			simpleHits.Add(1)
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			_, _ = fmt.Fprintf(w, `{"files":[`+
				`{"filename":"demo_pkg-1.0.0.tar.gz","upload-time":"%s"},`+
				`{"filename":"demo_pkg-1.0.0-py3-none-any.whl","upload-time":"%s"},`+
				`{"filename":"demo_pkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl","upload-time":"%s"}`+
				`]}`,
				now.Add(-365*24*time.Hour).Format(time.RFC3339),
				now.Add(-365*24*time.Hour).Format(time.RFC3339),
				now.Add(-24*time.Hour).Format(time.RFC3339),
			)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "pypi-file-ok")
	})

	h := newRegistryTestHarness(t, Config{
		Session: "devbox/py",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{MinReleaseAge: "7d"},
	}, &RegistryGateOptions{
		Now: func() time.Time { return now },
	}, handler)
	hc := h.client(t)

	// New wheel uploaded yesterday to a 1-year-old release is refused.
	code, body := doProxyReq(t, hc, http.MethodGet,
		"https://files.pythonhosted.org/packages/aa/bb/demo_pkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
		"pip/26.0")
	if code != http.StatusForbidden || !strings.Contains(body, "demo-pkg 1.0.0 is 1 day old") {
		t.Fatalf("new PyPI wheel = %d %q, want 403 gate:age", code, body)
	}
	if ev := h.lastAudit(); ev.Rule != "gate:age" {
		t.Errorf("audit rule = %q, want gate:age", ev.Rule)
	}

	// Old sdist and old wheel of the SAME release pass.
	for _, path := range []string{
		"https://files.pythonhosted.org/packages/aa/bb/demo_pkg-1.0.0.tar.gz",
		"https://files.pythonhosted.org/packages/aa/bb/demo_pkg-1.0.0-py3-none-any.whl",
	} {
		code, body = doProxyReq(t, hc, http.MethodGet, path, "pip/26.0")
		if code != http.StatusOK || body != "pypi-file-ok" {
			t.Fatalf("old PyPI file %s = %d %q, want 200 pypi-file-ok", path, code, body)
		}
	}
	if simpleHits.Load() != 1 {
		t.Errorf("PyPI Simple JSON hits = %d, want 1 (cached)", simpleHits.Load())
	}
}

func TestRegistryGateCratesIOCreatedAt(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var apiHits atomic.Int64

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host == "crates.io" && r.URL.Path == "/api/v1/crates/mycrate/0.2.0":
			apiHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"version":{"num":"0.2.0","created_at":"%s"}}`, now.Add(-24*time.Hour).Format(time.RFC3339))
		case r.Host == "crates.io" && r.URL.Path == "/api/v1/crates/mycrate/0.1.0":
			apiHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"version":{"num":"0.1.0","created_at":"%s"}}`, now.Add(-30*24*time.Hour).Format(time.RFC3339))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "crate-ok")
		}
	})

	h := newRegistryTestHarness(t, Config{
		Session: "devbox/rs",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{MinReleaseAge: "7d"},
	}, &RegistryGateOptions{
		Now: func() time.Time { return now },
	}, handler)
	hc := h.client(t)

	// Young crate on static.crates.io is refused.
	code, body := doProxyReq(t, hc, http.MethodGet, "https://static.crates.io/crates/mycrate/mycrate-0.2.0.crate", "cargo/1.85.0")
	if code != http.StatusForbidden || !strings.Contains(body, "mycrate 0.2.0 is 1 day old") {
		t.Fatalf("young static crate = %d %q, want 403 gate:age", code, body)
	}
	// Same young crate via crates.io API download route is refused using cache.
	code, _ = doProxyReq(t, hc, http.MethodGet, "https://crates.io/api/v1/crates/mycrate/0.2.0/download", "cargo/1.85.0")
	if code != http.StatusForbidden {
		t.Fatalf("young api crate = %d, want 403", code)
	}
	// Old crate passes.
	code, body = doProxyReq(t, hc, http.MethodGet, "https://static.crates.io/crates/mycrate/mycrate-0.1.0.crate", "cargo/1.85.0")
	if code != http.StatusOK || body != "crate-ok" {
		t.Fatalf("old crate = %d %q, want 200 crate-ok", code, body)
	}
	if apiHits.Load() != 2 {
		t.Errorf("crates.io metadata hits = %d, want 2 (0.2.0 cached + 0.1.0)", apiHits.Load())
	}
}

func TestRegistryGateGoIndexTimestampAndUncachedProbe(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	var (
		mu             sync.Mutex
		indexHits      int
		infoProbes     []string
		stalled        bool
		dynamicEntries []goIndexEntry
	)
	baseEntries := []goIndexEntry{
		// Backdated commit Time in .info (30 days old), but cached by proxy 1 day ago!
		{
			Path:      "example.com/backdated",
			Version:   "v1.2.3",
			Timestamp: now.Add(-24 * time.Hour).Format(time.RFC3339Nano),
		},
		// Uppercase module path to verify !-unescaping on proxy.golang.org.
		{
			Path:      "github.com/Azure/go-young",
			Version:   "v0.5.0",
			Timestamp: now.Add(-48 * time.Hour).Format(time.RFC3339Nano),
		},
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "index.golang.org":
			mu.Lock()
			indexHits++
			isStalled := stalled
			all := append(append([]goIndexEntry(nil), baseEntries...), dynamicEntries...)
			mu.Unlock()

			sinceStr := r.URL.Query().Get("since")
			since, _ := time.Parse(time.RFC3339Nano, sinceStr)
			w.Header().Set("Content-Type", "application/x-ndjson")
			for _, e := range all {
				ts, _ := time.Parse(time.RFC3339Nano, e.Timestamp)
				if isStalled && !ts.Before(now) {
					continue
				}
				if ts.After(since) {
					_, _ = fmt.Fprintf(w, `{"Path":%q,"Version":%q,"Timestamp":%q}`+"\n", e.Path, e.Version, e.Timestamp)
				}
			}
		case "proxy.golang.org":
			if strings.HasSuffix(r.URL.Path, ".info") {
				mu.Lock()
				infoProbes = append(infoProbes, r.URL.Path)
				switch r.URL.Path {
				case "/example.com/fresh/@v/v0.1.0.info":
					// First fetch caches the module now, so index lists it at now+1s.
					dynamicEntries = append(dynamicEntries, goIndexEntry{
						Path:      "example.com/fresh",
						Version:   "v0.1.0",
						Timestamp: now.Add(time.Second).Format(time.RFC3339Nano),
					})
				case "/example.com/ancient/@v/v1.0.0.info":
					// Already cached months ago: index advances past fetchTime with another module.
					dynamicEntries = append(dynamicEntries, goIndexEntry{
						Path:      "example.com/other",
						Version:   "v9.9.9",
						Timestamp: now.Add(2 * time.Second).Format(time.RFC3339Nano),
					})
				}
				mu.Unlock()
				// Deliberately return a 30-day-old author commit Time in .info to prove
				// the gate never trusts .info Time.
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"Version":"v1.2.3","Time":"%s"}`, now.Add(-30*24*time.Hour).Format(time.RFC3339))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "go-zip-ok")
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}
	})

	h := newRegistryTestHarness(t, Config{
		Session: "devbox/go",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{MinReleaseAge: "7d"},
	}, &RegistryGateOptions{
		Now:                 func() time.Time { return now },
		GoIndexWaitTimeout:  250 * time.Millisecond,
		GoIndexPollInterval: 20 * time.Millisecond,
	}, handler)
	hc := h.client(t)

	// Lazy init: Go .info/.mod metadata does not hit index.golang.org.
	code, _ := doProxyReq(t, hc, http.MethodGet, "https://proxy.golang.org/example.com/backdated/@v/v1.2.3.info", "Go-http-client/2.0")
	if code != http.StatusOK {
		t.Fatalf("go .info metadata status = %d, want 200", code)
	}
	mu.Lock()
	hitsBeforeZip := indexHits
	mu.Unlock()
	if hitsBeforeZip != 0 {
		t.Fatalf("index.golang.org hits before first Go .zip = %d, want 0 (lazy init)", hitsBeforeZip)
	}

	// 1. Go module whose .info Time is 30d old but index Timestamp is 1d old -> REFUSED (gate:age).
	code, body := doProxyReq(t, hc, http.MethodGet, "https://proxy.golang.org/example.com/backdated/@v/v1.2.3.zip", "Go-http-client/2.0")
	if code != http.StatusForbidden || !strings.Contains(body, "example.com/backdated v1.2.3 is 1 day old") {
		t.Fatalf("backdated Go zip = %d %q, want 403 gate:age", code, body)
	}
	if ev := h.lastAudit(); ev.Rule != "gate:age" {
		t.Errorf("backdated audit rule = %q, want gate:age", ev.Rule)
	}

	// 2. Uppercase !-escaped module path matches index entry -> REFUSED (gate:age).
	code, body = doProxyReq(t, hc, http.MethodGet, "https://proxy.golang.org/github.com/!azure/go-young/@v/v0.5.0.zip", "Go-http-client/2.0")
	if code != http.StatusForbidden || !strings.Contains(body, "github.com/Azure/go-young v0.5.0 is 2 days old") {
		t.Fatalf("escaped uppercase Go zip = %d %q, want 403 gate:age", code, body)
	}

	// 3. Uncached Go version asked with .zip alone triggers trusted .info probe -> appears in index -> REFUSED.
	code, body = doProxyReq(t, hc, http.MethodGet, "https://proxy.golang.org/example.com/fresh/@v/v0.1.0.zip", "Go-http-client/2.0")
	if code != http.StatusForbidden || !strings.Contains(body, "example.com/fresh v0.1.0") {
		t.Fatalf("uncached Go zip = %d %q, want 403 gate:age", code, body)
	}

	// 4. Old Go version outside the 7d window: .info probe succeeds and index passes fetchTime -> ALLOWED.
	code, body = doProxyReq(t, hc, http.MethodGet, "https://proxy.golang.org/example.com/ancient/@v/v1.0.0.zip", "Go-http-client/2.0")
	if code != http.StatusOK || body != "go-zip-ok" {
		t.Fatalf("ancient Go zip = %d %q, want 200 go-zip-ok", code, body)
	}

	// 5. Stalled index failing to pass fetchTime within WaitTimeout -> REFUSED (gate:unknown).
	mu.Lock()
	stalled = true
	now = now.Add(10 * time.Second)
	mu.Unlock()
	code, body = doProxyReq(t, hc, http.MethodGet, "https://proxy.golang.org/example.com/stalled/@v/v1.0.0.zip", "Go-http-client/2.0")
	if code != http.StatusForbidden || !strings.Contains(body, "publish time of example.com/stalled v1.0.0 is unknown") {
		t.Fatalf("stalled Go index = %d %q, want 403 gate:unknown", code, body)
	}
	if ev := h.lastAudit(); ev.Rule != "gate:unknown" {
		t.Errorf("stalled Go audit rule = %q, want gate:unknown", ev.Rule)
	}
}

func TestRegistryGateMaliciousFeedBuiltinAndOverlay(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "download-ok")
	})

	// min_release_age = "0d" disables the age gate while keeping the feed gate active.
	h := newRegistryTestHarness(t, Config{
		Session: "devbox/feed",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{MinReleaseAge: "0d"},
	}, nil, handler)
	hc := h.client(t)

	// Embedded release feed covers npm, PyPI, crates.io and Go with real MAL-* IDs.
	cases := []struct {
		url    string
		wantID string
		wantPk string
	}{
		{"https://registry.npmjs.org/ytreader/-/ytreader-103.99.99.tgz", "MAL-2023-1003", "ytreader 103.99.99"},
		{"https://files.pythonhosted.org/packages/aa/bb/tronpad-0.0.1-py3-none-any.whl", "MAL-2026-907", "tronpad 0.0.1"},
		{"https://static.crates.io/crates/rustdecimal/rustdecimal-0.1.0.crate", "MAL-2022-1", "rustdecimal 0.1.0"},
		{"https://proxy.golang.org/github.com/!buffer!zone!corp/config-loader/@v/v1.0.0.zip", "MAL-2026-3620", "github.com/BufferZoneCorp/config-loader v1.0.0"},
	}
	for _, tc := range cases {
		code, body := doProxyReq(t, hc, http.MethodGet, tc.url, "npm/11.0.0")
		want := fmt.Sprintf("%s: %s is in the malicious-package feed as %s. Try: remove it from the dependencies", brand.Name, tc.wantPk, tc.wantID)
		if code != http.StatusForbidden || body != want {
			t.Errorf("builtin feed %s:\n  got:  %d %q\n  want: 403 %q", tc.url, code, body, want)
		}
		if ev := h.lastAudit(); ev.Decision != "deny" || ev.Rule != "gate:feed" {
			t.Errorf("builtin feed %s audit = %+v, want deny gate:feed", tc.url, ev)
		}
	}

	// Host-installed gzipped feed overlay (StartArgs.FeedData) overrides the embedded feed.
	gz, err := feed.EncodeGzip(api.FeedDocument{
		Source:  "test",
		Licence: "Apache-2.0",
		Records: []api.FeedRecord{
			{ID: "MAL-2026-9999", Ecosystem: "npm", Package: "custom-evil", Versions: []string{"9.9.9"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	customFeed, err := LoadFeedIndex(gz)
	if err != nil {
		t.Fatal(err)
	}
	h2 := newRegistryTestHarness(t, Config{
		Session: "devbox/overlay",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{MinReleaseAge: "0d"},
	}, &RegistryGateOptions{Feed: customFeed}, handler)
	hc2 := h2.client(t)

	code, body := doProxyReq(t, hc2, http.MethodGet, "https://registry.npmjs.org/custom-evil/-/custom-evil-9.9.9.tgz", "npm/11.0.0")
	want := fmt.Sprintf("%s: custom-evil 9.9.9 is in the malicious-package feed as MAL-2026-9999. Try: remove it from the dependencies", brand.Name)
	if code != http.StatusForbidden || body != want {
		t.Fatalf("overlay feed = %d %q, want 403 %q", code, body, want)
	}
}

func TestRegistryGateNonRegistryTarballAndGitClone(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "%s %s", r.Method, r.URL.RequestURI())
	})

	h := newRegistryTestHarness(t, Config{
		Session: "devbox/auth-fix",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{MinReleaseAge: "7d"},
	}, nil, handler)
	hc := h.client(t)

	// Balanced code hosts must be intercepted so package-manager tarball fetches are refused.
	refused := []struct {
		url        string
		ua         string
		wantClient string
		wantHost   string
	}{
		{"https://codeload.github.com/acme/lib/tar.gz/refs/tags/v1.0.0", "npm/11.0.0 node/v22.0.0 linux x64", "npm", "codeload.github.com"},
		{"https://github.com/acme/lib/archive/v1.0.0.tar.gz", "pnpm/11.0.0", "pnpm", "github.com"},
		{"https://github.com/acme/lib/releases/download/v1.0/pkg.tgz", "yarn/4.10.0", "yarn", "github.com"},
		{"https://github.com/acme/lib/archive/main.zip", "Bun/1.3.0", "bun", "github.com"},
		{"https://codeload.github.com/acme/lib/zip/main", "Bun/1.3.0", "bun", "codeload.github.com"},
		{"https://github.com/acme/pylib/releases/download/v1/pylib-1.0-py3-none-any.whl", "pip/26.0", "pip", "github.com"},
		{"https://api.github.com/repos/acme/pylib/tarball/main", "uv/0.9.17", "uv", "api.github.com"},
	}
	for _, tc := range refused {
		code, body := doProxyReq(t, hc, http.MethodGet, tc.url, tc.ua)
		want := fmt.Sprintf("%s: %s fetched a tarball from %s, and devbox/auth-fix takes packages from registries only. Try: depend on a registry version",
			brand.Name, tc.wantClient, tc.wantHost)
		if code != http.StatusForbidden || body != want {
			t.Errorf("gate:url (%s %s):\n  got:  %d %q\n  want: 403 %q", tc.ua, tc.url, code, body, want)
		}
		if ev := h.lastAudit(); ev.Decision != "deny" || ev.Rule != "gate:url" || ev.Mode != string(ModeIntercept) {
			t.Errorf("gate:url audit = %+v, want deny gate:url intercept", ev)
		}
	}

	// git clone (GET info/refs and POST git-upload-pack) on intercepted code hosts still works!
	code, body := doProxyReq(t, hc, http.MethodGet, "https://github.com/acme/app.git/info/refs?service=git-upload-pack", "git/2.47.0")
	if code != http.StatusOK || !strings.HasPrefix(body, "GET /acme/app.git/info/refs") {
		t.Fatalf("git info/refs = %d %q, want 200", code, body)
	}
	code, body = doProxyReq(t, hc, http.MethodPost, "https://github.com/acme/app.git/git-upload-pack", "git/2.47.0")
	if code != http.StatusOK || body != "POST /acme/app.git/git-upload-pack" {
		t.Fatalf("git-upload-pack POST = %d %q, want 200", code, body)
	}

	// Non-package-manager client (curl) downloading an archive from an allowed code host passes.
	code, _ = doProxyReq(t, hc, http.MethodGet, "https://github.com/acme/app/archive/refs/tags/v1.0.tar.gz", "curl/8.8.0")
	if code != http.StatusOK {
		t.Fatalf("curl tarball on github.com = %d, want 200", code)
	}
}

func TestRegistryGateLookupTimeoutReturnsUnknownAndNoAutoOSVFetch(t *testing.T) {
	var seenOSV atomic.Bool
	unblock := make(chan struct{})
	t.Cleanup(func() { close(unblock) })

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Host, "osv") || strings.Contains(r.URL.Path, "all.zip") {
			seenOSV.Store(true)
		}
		if r.Host == "registry.npmjs.org" && r.URL.Path == "/left-pad" {
			select {
			case <-unblock:
			case <-r.Context().Done():
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})

	h := newRegistryTestHarness(t, Config{
		Session: "devbox/timeout",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{MinReleaseAge: "7d"},
	}, &RegistryGateOptions{
		LookupTimeout: 150 * time.Millisecond,
	}, handler)
	hc := h.client(t)

	code, body := doProxyReq(t, hc, http.MethodGet, "https://registry.npmjs.org/left-pad/-/left-pad-1.4.0.tgz", "npm/11.0.0")
	want := fmt.Sprintf("%s: the publish time of left-pad 1.4.0 is unknown, so it is refused. Try: run the command again", brand.Name)
	if code != http.StatusForbidden || body != want {
		t.Fatalf("timeout lookup = %d %q, want 403 %q", code, body, want)
	}
	if ev := h.lastAudit(); ev.Decision != "deny" || ev.Rule != "gate:unknown" {
		t.Errorf("timeout audit = %+v, want deny gate:unknown", ev)
	}
	if seenOSV.Load() {
		t.Fatal("egress server fetched an OSV feed automatically; feed must only update via host upgrade --feed")
	}
}

func FuzzParsePackageDownload(f *testing.F) {
	seeds := []struct {
		host, canon, raw, ua string
	}{
		{"registry.npmjs.org", "/left-pad/-/left-pad-1.4.0.tgz", "", "npm/11.0.0"},
		{"registry.npmjs.org", "/@scope/pkg/-/pkg-2.1.0-beta.1.tgz", "/@scope%2fpkg/-/pkg-2.1.0-beta.1.tgz", "pnpm/11.0.0"},
		{"registry.npmjs.org", "/@scope/pkg/-/pkg-1.0.0.tgz", "/%40scope%2Fpkg/-/pkg-1.0.0.tgz", "npm/11.0.0"},
		{"registry.npmjs.org", "/left-pad/-/left-pad-1.4.0.tgz", "/left%2dpad/-/left-pad-1.4.0.tgz", "npm/11.0.0"},
		{"registry.npmjs.org", "/left-pad", "", "npm/11.0.0"},
		{"files.pythonhosted.org", "/packages/aa/bb/requests-2.32.3-py3-none-any.whl", "", "pip/26.0"},
		{"files.pythonhosted.org", "/packages/aa/bb/my-pkg-1.2.3-1.tar.gz", "", "uv/0.9.17"},
		{"static.crates.io", "/crates/serde/serde-1.0.215.crate", "", "cargo/1.85.0"},
		{"crates.io", "/api/v1/crates/serde/1.0.215/download", "", "cargo/1.85.0"},
		{"proxy.golang.org", "/github.com/!azure/go-autorest/@v/v14.2.0+incompatible.zip", "", "Go-http-client/2.0"},
		{"proxy.golang.org", "/github.com/bad/!/@v/v1.0.0.zip", "", "Go-http-client/2.0"},
		{"codeload.github.com", "/acme/lib/tar.gz/main", "", "yarn/4.10.0"},
		{"github.com", "/acme/lib/../../etc/passwd.tgz", "", "bun/1.3.0"},
	}
	for _, s := range seeds {
		f.Add(s.host, s.canon, s.raw, s.ua)
	}
	f.Fuzz(func(t *testing.T, host, canon, raw, ua string) {
		dl, ok := ParsePackageDownload(host, canon, raw)
		if ok {
			if dl.Ecosystem == "" || dl.Name == "" || dl.Version == "" {
				t.Fatalf("incomplete PackageDownload for (%q, %q, %q): %+v", host, canon, raw, dl)
			}
			if strings.ContainsAny(dl.Version, "/\\") {
				t.Fatalf("unsafe version %q from (%q, %q, %q)", dl.Version, host, canon, raw)
			}
		}
		_, _ = DetectPackageManagerUA(ua)
		_ = IsArchivePath(canon)
		_ = IsRegistryDownloadHost(host)
	})
}

func TestRegistryCacheBoundsAndExpiryEviction(t *testing.T) {
	base := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	c := newRegistryCache[int](3, 1000)

	// Expired entries are deleted on lookup and on insertion pressure.
	c.put("a", 1, 100, base.Add(time.Minute), base)
	c.put("b", 2, 100, base.Add(time.Minute), base)
	c.put("c", 3, 100, base.Add(10*time.Minute), base)

	if _, ok := c.get("a", base.Add(2*time.Minute)); ok {
		t.Fatal("expected expired entry a to miss")
	}
	if _, stillPresent := c.entries["a"]; stillPresent {
		t.Fatal("expected expired entry a to be deleted from map on miss")
	}

	// Inserting at capacity prunes expired b before evicting live c.
	c.put("d", 4, 100, base.Add(10*time.Minute), base.Add(2*time.Minute))
	c.put("e", 5, 100, base.Add(10*time.Minute), base.Add(2*time.Minute))
	if _, stillB := c.entries["b"]; stillB {
		t.Fatal("expected expired entry b to be reclaimed before live eviction")
	}
	if len(c.entries) != 3 {
		t.Fatalf("cache len = %d, want 3 (c, d, e)", len(c.entries))
	}

	// Touch c so d becomes oldest, then insert f -> evicts d (keeps c, e, f).
	if v, ok := c.get("c", base.Add(3*time.Minute)); !ok || v != 3 {
		t.Fatalf("get(c) = (%d, %v), want (3, true)", v, ok)
	}
	c.put("f", 6, 100, base.Add(10*time.Minute), base.Add(3*time.Minute))
	if len(c.entries) != 3 {
		t.Fatalf("cache len after entry cap eviction = %d, want 3", len(c.entries))
	}
	if _, hasD := c.entries["d"]; hasD {
		t.Fatal("expected LRU entry d to be evicted")
	}

	// Byte cap evicts older entries to stay within maxBytes, and skips entries larger than maxBytes.
	cb := newRegistryCache[int](100, 250)
	cb.put("x1", 1, 100, base.Add(time.Hour), base)
	cb.put("x2", 2, 100, base.Add(time.Hour), base)
	cb.put("x3", 3, 100, base.Add(time.Hour), base)
	if cb.usedBytes > 250 || len(cb.entries) != 2 {
		t.Fatalf("byte-capped cache usedBytes=%d len=%d, want <=250 and len=2", cb.usedBytes, len(cb.entries))
	}
	cb.put("huge", 99, 500, base.Add(time.Hour), base)
	if _, hasHuge := cb.entries["huge"]; hasHuge {
		t.Fatal("expected oversized entry exceeding maxBytes not to be cached")
	}
}
