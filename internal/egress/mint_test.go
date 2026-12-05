package egress

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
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

func TestMintRegistrySwapTripwireIdentityPinAndClose(t *testing.T) {
	reg, err := NewMintRegistry()
	if err != nil {
		t.Fatalf("NewMintRegistry: %v", err)
	}
	realTok := "ghp_" + strings.Repeat("a1B2", 9) // 36 chars after ghp_
	snt, err := reg.RegisterBoundHost([]string{"api.github.com", "github.com"}, "GITHUB_TOKEN", "Authorization", "Bearer {value}", realTok)
	if err != nil {
		t.Fatalf("RegisterBoundHost: %v", err)
	}
	if !strings.HasPrefix(snt, sentinelPrefix) || strings.Contains(snt, realTok) {
		t.Fatalf("unexpected sentinel %q", snt)
	}

	// 1. Bearer sentinel swap on bound host.
	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	req.Header.Set("Authorization", "Bearer "+snt)
	name, err := reg.SwapRequestCredentials("api.github.com", req)
	if err != nil {
		t.Fatalf("SwapRequestCredentials Bearer: %v", err)
	}
	if name != "GITHUB_TOKEN" || req.Header.Get("Authorization") != "Bearer "+realTok {
		t.Fatalf("unexpected Bearer swap: name=%q auth=%q", name, req.Header.Get("Authorization"))
	}

	// 2. HTTP Basic auth sentinel swap (git over HTTPS).
	reqBasic, _ := http.NewRequest(http.MethodPost, "https://github.com/acme/app.git/git-receive-pack", nil)
	reqBasic.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("x-access-token:"+snt)))
	if _, err := reg.SwapRequestCredentials("github.com", reqBasic); err != nil {
		t.Fatalf("SwapRequestCredentials Basic: %v", err)
	}
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+realTok))
	if got := reqBasic.Header.Get("Authorization"); got != wantBasic {
		t.Fatalf("Basic swap got %q, want %q", got, wantBasic)
	}

	// 3. Tripwire: sentinel to foreign host is refused.
	reqForeign, _ := http.NewRequest(http.MethodGet, "https://evil.example/steal", nil)
	reqForeign.Header.Set("Authorization", "Bearer "+snt)
	if _, err := reg.SwapRequestCredentials("evil.example", reqForeign); !errors.Is(err, ErrSecretMisuse) {
		t.Fatalf("foreign host sentinel err = %v, want ErrSecretMisuse", err)
	}

	// 4. Tripwire: sentinel in URL path or query is refused even on bound host.
	reqURL, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user?tok="+snt, nil)
	if _, err := reg.SwapRequestCredentials("api.github.com", reqURL); !errors.Is(err, ErrSecretMisuse) {
		t.Fatalf("URL sentinel err = %v, want ErrSecretMisuse", err)
	}

	// 5. Tripwire: sentinel in non-credential header is refused.
	reqHdr, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	reqHdr.Header.Set("X-Custom-Leak", snt)
	if _, err := reg.SwapRequestCredentials("api.github.com", reqHdr); !errors.Is(err, ErrSecretMisuse) {
		t.Fatalf("non-credential header sentinel err = %v, want ErrSecretMisuse", err)
	}

	// 6. Identity pin: foreign credential in pinned header on bound host is refused.
	reqPin, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	reqPin.Header.Set("Authorization", "Bearer foreign-planted-token")
	if _, err := reg.SwapRequestCredentials("api.github.com", reqPin); !errors.Is(err, ErrSecretMisuse) {
		t.Fatalf("identity pin err = %v, want ErrSecretMisuse", err)
	}

	// 7. Echo replacement + newly minted credential replacement (idempotent).
	mintedTok := "gho_" + strings.Repeat("Z9y8", 9)
	respBody := []byte(fmt.Sprintf(`{"echo":%q,"new_token":%q}`, realTok, mintedTok))
	scanned, echoes, minted, err := reg.ScanAndMintResponse("api.github.com", respBody)
	if err != nil {
		t.Fatalf("ScanAndMintResponse: %v", err)
	}
	if echoes != 1 || len(minted) != 1 || minted[0].PatternID != "github-oauth" {
		t.Fatalf("ScanAndMintResponse: echoes=%d minted=%+v", echoes, minted)
	}
	if bytes.Contains(scanned, []byte(realTok)) || bytes.Contains(scanned, []byte(mintedTok)) {
		t.Fatalf("raw secret survived in scanned body: %s", string(scanned))
	}
	if !bytes.Contains(scanned, []byte(snt)) || !bytes.Contains(scanned, []byte(minted[0].Sentinel)) {
		t.Fatalf("sentinels missing in scanned body: %s", string(scanned))
	}

	// Scanning the same minted token again reuses the existing sentinel and emits no new mint.
	scanned2, _, minted2, err := reg.ScanAndMintResponse("api.github.com", []byte(mintedTok))
	if err != nil {
		t.Fatalf("second ScanAndMintResponse: %v", err)
	}
	if len(minted2) != 0 || string(scanned2) != minted[0].Sentinel {
		t.Fatalf("second scan got %q minted=%+v, want reused sentinel %q", string(scanned2), minted2, minted[0].Sentinel)
	}

	// 8. Close zeros every stored secret byte slice in memory.
	entry := reg.bySentinel[minted[0].Sentinel]
	reg.Close()
	for i, b := range entry.value {
		if b != 0 {
			t.Fatalf("entry.value[%d] = %d after Close, want 0", i, b)
		}
	}
}

func TestMintRegistryRedactMapShortAndCollidingSentinels(t *testing.T) {
	reg, err := NewMintRegistry()
	if err != nil {
		t.Fatalf("NewMintRegistry: %v", err)
	}
	t.Cleanup(reg.Close)

	cases := []struct {
		label    string
		value    string
		sentinel string
	}{
		{"SHORT", "val-short-1", "tok"},
		{"SHORT", "val-short-2", "snt_short"},
		{"SHARED", "val-prefix-1", "snt_abcdef1111111111"},
		{"SHARED", "val-prefix-2", "snt_abcdef2222222222"},
	}
	for _, tc := range cases {
		got, err := reg.RegisterBoundHostSentinel([]string{"api.example.com"}, tc.label, "Authorization", "Bearer {value}", tc.value, tc.sentinel)
		if err != nil {
			t.Fatalf("RegisterBoundHostSentinel(%q): %v", tc.sentinel, err)
		}
		if got != tc.sentinel {
			t.Fatalf("sentinel = %q, want %q", got, tc.sentinel)
		}
	}

	rm := reg.RedactMap()
	if len(rm) != len(cases)*2 {
		t.Fatalf("RedactMap len = %d, want %d: %v", len(rm), len(cases)*2, rm)
	}
	seen := make(map[string]bool, len(rm))
	for _, v := range rm {
		seen[v] = true
	}
	for _, tc := range cases {
		if !seen[tc.value] {
			t.Errorf("RedactMap missing secret value %q: %v", tc.value, rm)
		}
		if !seen[tc.sentinel] {
			t.Errorf("RedactMap missing sentinel %q: %v", tc.sentinel, rm)
		}
	}
	red := NewRedactor(nil)
	red.Merge(rm)
	for _, tc := range cases {
		p := red.Path("/leak/" + tc.value + "/" + tc.sentinel)
		if strings.Contains(p, tc.value) || strings.Contains(p, tc.sentinel) {
			t.Errorf("Redactor did not scrub %q / %q from %q", tc.value, tc.sentinel, p)
		}
	}
}

func TestInterceptResponseScanningMintedSecretAndGzip(t *testing.T) {
	mintedPlain := "ghp_" + strings.Repeat("Ab12", 9)
	mintedGzip := "gho_" + strings.Repeat("Cd34", 9)
	boundReal := "ghp_" + strings.Repeat("Xy90", 9)

	var (
		mu             sync.Mutex
		sawAcceptEnc   []string
		sawAuthHeaders []string
		upstreamHits   atomic.Int64
		audits         []AuditEvent
		auditMu        sync.Mutex
	)

	upCA, err := NewSessionCA()
	if err != nil {
		t.Fatalf("NewSessionCA upstream: %v", err)
	}
	t.Cleanup(upCA.Close)

	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		mu.Lock()
		sawAcceptEnc = append(sawAcceptEnc, r.Header.Get("Accept-Encoding"))
		sawAuthHeaders = append(sawAuthHeaders, r.Header.Get("Authorization"))
		mu.Unlock()

		switch r.URL.Path {
		case "/mint-plain":
			// Upstream honours Accept-Encoding: identity and returns plain JSON.
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"token":%q,"echo":%q}`, mintedPlain, boundReal)
		case "/mint-gzip-forced":
			// Upstream ignores Accept-Encoding: identity and sends gzipped JSON!
			var gz bytes.Buffer
			gw := gzip.NewWriter(&gz)
			_, _ = fmt.Fprintf(gw, `{"token":%q}`, mintedGzip)
			_ = gw.Close()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gz.Bytes())
		case "/unsupported-br":
			w.Header().Set("Content-Encoding", "br")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("compressed-brotli-bytes"))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	upstream.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := chi.ServerName
			if name == "" {
				name = "api.github.com"
			}
			return upCA.LeafForHost(name)
		},
	}
	upstream.StartTLS()
	t.Cleanup(upstream.Close)
	upPort := upstream.Listener.Addr().(*net.TCPAddr).Port

	eng, err := NewEngine(Config{
		Session:   "devbox/mint",
		SessionID: "mnt23456",
		Sandbox:   SandboxConfig{Preset: PresetBalanced},
		Network:   NetworkConfig{Allow: []string{"other.example"}},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	mint, err := NewMintRegistry()
	if err != nil {
		t.Fatalf("NewMintRegistry: %v", err)
	}
	boundSentinel, err := mint.RegisterBoundHost([]string{"api.github.com"}, "GITHUB_TOKEN", "Authorization", "Bearer {value}", boundReal)
	if err != nil {
		t.Fatalf("RegisterBoundHost: %v", err)
	}
	eng.RegisterBoundHosts([]string{"api.github.com"})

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

	egSrv, err := NewServer(ServerOptions{
		Engine: eng,
		Addrs:  addrs,
		Dialer: dialer,
		Mint:   mint,
		UpstreamTLS: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    upCA.CertPool(),
		},
		Audit: func(ev AuditEvent) {
			auditMu.Lock()
			audits = append(audits, ev)
			auditMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(egSrv.Close)

	proxySrv := httptest.NewServer(egSrv)
	t.Cleanup(proxySrv.Close)
	proxyURL, _ := url.Parse(proxySrv.URL)

	tr := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    egSrv.CA.CertPool(),
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	// Case 1: guest asks for Accept-Encoding: gzip; proxy rewrites upstream to
	// identity, scans response, replaces echo + minted token with sentinels.
	req1, _ := http.NewRequest(http.MethodGet, "https://api.github.com/mint-plain", nil)
	req1.Header.Set("Accept-Encoding", "gzip")
	req1.Header.Set("Authorization", "Bearer "+boundSentinel)
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("GET /mint-plain: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("/mint-plain status = %d, want 200", resp1.StatusCode)
	}
	if strings.Contains(string(body1), mintedPlain) || strings.Contains(string(body1), boundReal) {
		t.Fatalf("raw secret leaked to guest in /mint-plain: %s", string(body1))
	}
	if !strings.Contains(string(body1), boundSentinel) || !strings.Contains(string(body1), sentinelPrefix) {
		t.Fatalf("sentinels missing in /mint-plain response: %s", string(body1))
	}
	mu.Lock()
	if len(sawAcceptEnc) == 0 || sawAcceptEnc[0] != "identity" {
		t.Fatalf("upstream Accept-Encoding = %v, want identity", sawAcceptEnc)
	}
	if len(sawAuthHeaders) == 0 || sawAuthHeaders[0] != "Bearer "+boundReal {
		t.Fatalf("upstream Authorization = %v, want real bound secret", sawAuthHeaders)
	}
	mu.Unlock()

	// Case 2: guest asks for Accept-Encoding: gzip AND upstream ignores identity
	// and sends Content-Encoding: gzip anyway -> proxy decodes, scans, mints!
	req2, _ := http.NewRequest(http.MethodGet, "https://api.github.com/mint-gzip-forced", nil)
	req2.Header.Set("Accept-Encoding", "gzip")
	req2.Header.Set("Authorization", "Bearer "+boundSentinel)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("GET /mint-gzip-forced: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("/mint-gzip-forced status = %d, want 200", resp2.StatusCode)
	}
	if resp2.Header.Get("Content-Encoding") != "" {
		t.Fatalf("/mint-gzip-forced kept Content-Encoding=%q", resp2.Header.Get("Content-Encoding"))
	}
	if strings.Contains(string(body2), mintedGzip) {
		t.Fatalf("gzipped minted secret leaked raw to guest: %s", string(body2))
	}
	idx := strings.Index(string(body2), sentinelPrefix)
	if idx < 0 || idx+len(sentinelPrefix)+32 > len(body2) {
		t.Fatalf("expected minted sentinel in /mint-gzip-forced body: %s", string(body2))
	}
	mintedSentinel := string(body2[idx : idx+len(sentinelPrefix)+32])

	// Case 3: guest uses the minted sentinel on api.github.com -> upstream gets real mintedGzip!
	req3, _ := http.NewRequest(http.MethodGet, "https://api.github.com/use-minted", nil)
	req3.Header.Set("Authorization", "Bearer "+mintedSentinel)
	resp3, err := client.Do(req3)
	if err != nil {
		t.Fatalf("GET /use-minted: %v", err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("/use-minted status = %d, want 200", resp3.StatusCode)
	}
	mu.Lock()
	gotAuth := sawAuthHeaders[len(sawAuthHeaders)-1]
	mu.Unlock()
	if gotAuth != "Bearer "+mintedGzip {
		t.Fatalf("upstream saw Authorization=%q, want Bearer <mintedGzip>", gotAuth)
	}

	// Case 4: guest tries to exfiltrate mintedSentinel to another intercepted host -> 403 secret_misuse!
	hitsBefore := upstreamHits.Load()
	reqLeak, _ := http.NewRequest(http.MethodGet, "https://registry.npmjs.org/pkg", nil)
	reqLeak.Header.Set("Authorization", "Bearer "+mintedSentinel)
	respLeak, err := client.Do(reqLeak)
	if err != nil {
		t.Fatalf("GET exfil check: %v", err)
	}
	_ = respLeak.Body.Close()
	if respLeak.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign host sentinel status = %d, want 403", respLeak.StatusCode)
	}
	if upstreamHits.Load() != hitsBefore {
		t.Fatalf("foreign host sentinel reached upstream!")
	}

	// Case 5: unsupported Content-Encoding: br from bound host fails closed (502).
	reqBr, _ := http.NewRequest(http.MethodGet, "https://api.github.com/unsupported-br", nil)
	reqBr.Header.Set("Authorization", "Bearer "+boundSentinel)
	respBr, err := client.Do(reqBr)
	if err != nil {
		t.Fatalf("GET /unsupported-br: %v", err)
	}
	_ = respBr.Body.Close()
	if respBr.StatusCode != http.StatusBadGateway {
		t.Fatalf("/unsupported-br status = %d, want 502 fail-closed", respBr.StatusCode)
	}

	// Audit log recorded secret_minted events and NEVER contains raw secret values.
	auditMu.Lock()
	mintedEvents := 0
	for _, ev := range audits {
		if ev.Rule == "secret_minted" && ev.Minted > 0 {
			mintedEvents++
		}
		if strings.Contains(ev.Why, mintedPlain) || strings.Contains(ev.Why, mintedGzip) || strings.Contains(ev.Why, boundReal) {
			t.Fatalf("audit event leaked raw secret value: %+v", ev)
		}
	}
	auditMu.Unlock()
	if mintedEvents < 2 {
		t.Fatalf("expected >= 2 secret_minted audit events, got %d", mintedEvents)
	}
}

func TestMintRegistryBoundedCapacity(t *testing.T) {
	t.Run("default_per_host_cap_and_dedup", func(t *testing.T) {
		reg, err := NewMintRegistry()
		if err != nil {
			t.Fatalf("NewMintRegistry: %v", err)
		}
		t.Cleanup(reg.Close)
		boundTok := "ghp_" + strings.Repeat("Z1y2", 9)
		if _, err := reg.RegisterBoundHost([]string{"api.github.com"}, "GITHUB_TOKEN", "Authorization", "Bearer {value}", boundTok); err != nil {
			t.Fatal(err)
		}

		var firstTok, firstSentinel string
		for i := range defaultMaxMintedPerHost {
			tok := fmt.Sprintf("ghp_%036d", i)
			out, _, minted, err := reg.ScanAndMintResponse("api.github.com", []byte(tok))
			if err != nil {
				t.Fatalf("mint %d: unexpected error: %v", i, err)
			}
			if len(minted) != 1 || bytes.Contains(out, []byte(tok)) {
				t.Fatalf("mint %d: unexpected result out=%q minted=%+v", i, out, minted)
			}
			if i == 0 {
				firstTok = tok
				firstSentinel = minted[0].Sentinel
			}
		}

		// Re-scanning an already-minted token at capacity succeeds in O(1) without minting.
		outDup, _, mintedDup, err := reg.ScanAndMintResponse("api.github.com", []byte(firstTok))
		if err != nil || len(mintedDup) != 0 || string(outDup) != firstSentinel {
			t.Fatalf("dedup at cap: out=%q minted=%+v err=%v", outDup, mintedDup, err)
		}

		// One more distinct token fails closed with ErrMintCapacityExceeded.
		overflowTok := fmt.Sprintf("ghp_%036d", defaultMaxMintedPerHost+1)
		outOver, _, mintedOver, err := reg.ScanAndMintResponse("api.github.com", []byte(overflowTok))
		if !errors.Is(err, ErrMintCapacityExceeded) || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("overflow err = %v, want ErrMintCapacityExceeded with Try:", err)
		}
		if outOver != nil || len(mintedOver) != 0 {
			t.Fatalf("overflow returned out=%q minted=%+v, want nil", outOver, mintedOver)
		}
		// Total entries = 1 user-bound + defaultMaxMintedPerHost minted.
		if got := len(reg.bySentinel); got != 1+defaultMaxMintedPerHost {
			t.Fatalf("bySentinel len = %d, want %d", got, 1+defaultMaxMintedPerHost)
		}
		// User-bound registration is never blocked by minted capacity.
		if _, err := reg.RegisterBoundHost([]string{"api.github.com"}, "SECOND_TOKEN", "X-Auth-Token", "{value}", "bound-2"); err != nil {
			t.Fatalf("RegisterBoundHost at minted cap: %v", err)
		}
	})

	t.Run("atomic_rollback_and_global_and_byte_caps", func(t *testing.T) {
		reg, err := NewMintRegistry()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(reg.Close)
		reg.maxPerHost = 2
		reg.maxTotal = 3
		reg.maxBytes = 100
		reg.MarkBoundHost("a.example")
		reg.MarkBoundHost("b.example")

		// Seed 1 token (40 bytes) on a.example.
		tok0 := fmt.Sprintf("ghp_%036d", 0)
		_, _, m0, err := reg.ScanAndMintResponse("a.example", []byte(tok0))
		if err != nil || len(m0) != 1 {
			t.Fatalf("seed mint: minted=%+v err=%v", m0, err)
		}

		// A single response with 2 new tokens exceeds maxPerHost=2 -> BOTH rolled back!
		tok1 := fmt.Sprintf("ghp_%036d", 1)
		tok2 := fmt.Sprintf("ghp_%036d", 2)
		if out, _, minted, err := reg.ScanAndMintResponse("a.example", []byte(tok1+" "+tok2)); !errors.Is(err, ErrMintCapacityExceeded) || out != nil || len(minted) != 0 {
			t.Fatalf("batch overflow: out=%q minted=%+v err=%v", out, minted, err)
		}
		if reg.mintedTotal != 1 || reg.mintedPerHost["a.example"] != 1 || len(reg.bySentinel) != 1 {
			t.Fatalf("rollback left stale state: total=%d perHost=%d bySentinel=%d", reg.mintedTotal, reg.mintedPerHost["a.example"], len(reg.bySentinel))
		}

		// Byte cap (maxBytes=100): second 40-byte token fits (80 <= 100), third (120 > 100) fails closed.
		_, _, m1, err := reg.ScanAndMintResponse("b.example", []byte(tok1))
		if err != nil || len(m1) != 1 {
			t.Fatalf("second host mint: minted=%+v err=%v", m1, err)
		}
		if _, _, _, err := reg.ScanAndMintResponse("b.example", []byte(tok2)); !errors.Is(err, ErrMintCapacityExceeded) {
			t.Fatalf("byte cap err = %v, want ErrMintCapacityExceeded", err)
		}

		// Raise byte cap and verify global cap (maxTotal=3) across hosts.
		reg.maxBytes = 1 << 20
		if _, _, _, err := reg.ScanAndMintResponse("b.example", []byte(tok2)); err != nil {
			t.Fatalf("third total mint: %v", err)
		}
		tok3 := fmt.Sprintf("ghp_%036d", 3)
		if _, _, _, err := reg.ScanAndMintResponse("a.example", []byte(tok3)); !errors.Is(err, ErrMintCapacityExceeded) {
			t.Fatalf("global cap err = %v, want ErrMintCapacityExceeded", err)
		}

		// RedactMapFor returns ONLY the requested newly minted entry (not m0).
		inc := reg.RedactMapFor(m1)
		if len(inc) != 2 {
			t.Fatalf("RedactMapFor(m1) len = %d, want 2: %v", len(inc), inc)
		}
		red := NewRedactor(nil)
		red.Merge(inc)
		if p := red.Path("/" + tok1 + "/" + m1[0].Sentinel); strings.Contains(p, tok1) || strings.Contains(p, m1[0].Sentinel) {
			t.Fatalf("incremental Redactor did not scrub newly minted token/sentinel: %q", p)
		}
		if p := red.Path("/" + tok0); !strings.Contains(p, tok0) {
			t.Fatalf("RedactMapFor unexpectedly included unrelated earlier token: %q", p)
		}
	})
}

func TestSwapRequestCredentialsIdentityPinMultiValueSiblingAndHints(t *testing.T) {
	reg, err := NewMintRegistry()
	if err != nil {
		t.Fatalf("NewMintRegistry: %v", err)
	}
	t.Cleanup(reg.Close)

	realTok := "ghp_" + strings.Repeat("c3D4", 9)
	snt, err := reg.RegisterBoundHost([]string{"api.github.com"}, "GITHUB_TOKEN", "Authorization", "Bearer {value}", realTok)
	if err != nil {
		t.Fatalf("RegisterBoundHost: %v", err)
	}

	cases := []struct {
		name      string
		host      string
		rawURL    string
		hdrs      http.Header
		wantInHdr map[string][]string
	}{
		{
			name:   "empty_first_value_then_foreign",
			host:   "api.github.com",
			rawURL: "https://api.github.com/user",
			hdrs:   http.Header{"Authorization": {"", "Bearer ghp_foreign_token"}},
		},
		{
			name:      "sentinel_first_value_then_foreign_no_partial_mutation",
			host:      "api.github.com",
			rawURL:    "https://api.github.com/user",
			hdrs:      http.Header{"Authorization": {"Bearer " + snt, "Bearer ghp_foreign_token"}},
			wantInHdr: map[string][]string{"Authorization": {"Bearer " + snt, "Bearer ghp_foreign_token"}},
		},
		{
			name:      "sentinel_in_x_api_key_with_foreign_authorization",
			host:      "api.github.com",
			rawURL:    "https://api.github.com/user",
			hdrs:      http.Header{"X-Api-Key": {snt}, "Authorization": {"Bearer ghp_foreign_token"}},
			wantInHdr: map[string][]string{"X-Api-Key": {snt}, "Authorization": {"Bearer ghp_foreign_token"}},
		},
		{
			name:      "sentinel_in_authorization_with_foreign_x_api_key",
			host:      "api.github.com",
			rawURL:    "https://api.github.com/user",
			hdrs:      http.Header{"Authorization": {"Bearer " + snt}, "X-Api-Key": {"foreign-key"}},
			wantInHdr: map[string][]string{"Authorization": {"Bearer " + snt}, "X-Api-Key": {"foreign-key"}},
		},
		{
			name:   "sentinel_in_url",
			host:   "api.github.com",
			rawURL: "https://api.github.com/user?token=" + snt,
			hdrs:   http.Header{},
		},
		{
			name:   "sentinel_to_unbound_host",
			host:   "evil.example",
			rawURL: "https://evil.example/steal",
			hdrs:   http.Header{"Authorization": {"Bearer " + snt}},
		},
		{
			name:   "sentinel_in_non_credential_header",
			host:   "api.github.com",
			rawURL: "https://api.github.com/user",
			hdrs:   http.Header{"X-Debug": {snt}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.rawURL, nil)
			for k, vals := range tc.hdrs {
				req.Header[k] = append([]string(nil), vals...)
			}
			_, err := reg.SwapRequestCredentials(tc.host, req)
			if !errors.Is(err, ErrSecretMisuse) {
				t.Fatalf("SwapRequestCredentials err = %v, want ErrSecretMisuse", err)
			}
			if !strings.Contains(err.Error(), "Try:") {
				t.Fatalf("SwapRequestCredentials err = %q, want Try: hint", err.Error())
			}
			for k, wantVals := range tc.wantInHdr {
				gotVals := req.Header[k]
				if len(gotVals) != len(wantVals) {
					t.Fatalf("header %s len = %d, want %d (%v)", k, len(gotVals), len(wantVals), gotVals)
				}
				for i := range wantVals {
					if gotVals[i] != wantVals[i] || strings.Contains(gotVals[i], realTok) {
						t.Fatalf("header %s[%d] = %q, want unmutated %q (must not leak real secret)", k, i, gotVals[i], wantVals[i])
					}
				}
			}
		})
	}
}

func TestRegisterBoundHostSentinelReRegisterCleansHashAndZeroesPrevious(t *testing.T) {
	reg, err := NewMintRegistry()
	if err != nil {
		t.Fatalf("NewMintRegistry: %v", err)
	}
	t.Cleanup(reg.Close)

	oldTok := "ghp_" + strings.Repeat("O1d2", 9)
	newTok := "ghp_" + strings.Repeat("N3w4", 9)
	const fixedSnt = "snt_fixed_reregister_test"

	if _, err := reg.RegisterBoundHostSentinel([]string{"api.github.com"}, "GITHUB_TOKEN", "Authorization", "Bearer {value}", oldTok, fixedSnt); err != nil {
		t.Fatalf("first RegisterBoundHostSentinel: %v", err)
	}
	oldEntry := reg.bySentinel[fixedSnt]
	if oldEntry == nil {
		t.Fatal("missing initial entry")
	}
	oldBacking := oldEntry.value

	if _, err := reg.RegisterBoundHostSentinel([]string{"api.github.com"}, "GITHUB_TOKEN", "Authorization", "Bearer {value}", newTok, fixedSnt); err != nil {
		t.Fatalf("second RegisterBoundHostSentinel: %v", err)
	}
	for i, b := range oldBacking {
		if b != 0 {
			t.Fatalf("displaced secret byte %d = %#x, want 0", i, b)
		}
	}

	// Old token must no longer map to fixedSnt via byHostHash.
	out, echoes, minted, err := reg.ScanAndMintResponse("api.github.com", []byte("token="+oldTok))
	if err != nil {
		t.Fatalf("ScanAndMintResponse(oldTok): %v", err)
	}
	if echoes != 0 || len(minted) != 1 || minted[0].Sentinel == fixedSnt || bytes.Contains(out, []byte(fixedSnt)) {
		t.Fatalf("stale byHostHash reused replaced sentinel: out=%q echoes=%d minted=%+v", out, echoes, minted)
	}
	// New token echoes still map to fixedSnt.
	outNew, echoesNew, mintedNew, err := reg.ScanAndMintResponse("api.github.com", []byte("token="+newTok))
	if err != nil {
		t.Fatalf("ScanAndMintResponse(newTok): %v", err)
	}
	if echoesNew != 1 || len(mintedNew) != 0 || string(outNew) != "token="+fixedSnt {
		t.Fatalf("new token echo mismatch: out=%q echoes=%d minted=%+v", outNew, echoesNew, mintedNew)
	}
}
