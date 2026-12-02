package egress

import (
	"context"
	"crypto/tls"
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
	"github.com/iamlakshya/simstim/internal/egress/classify"
)

func TestRoundTripViaGatewayBoundsOversizedSSEResponse(t *testing.T) {
	t.Parallel()

	var chunksSent atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		chunk := "data: " + strings.Repeat("x", 4096) + "\n\n"
		for range 128 {
			if r.Context().Err() != nil {
				return
			}
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
			chunksSent.Add(1)
			if fl != nil {
				fl.Flush()
			}
		}
	}))
	defer upstream.Close()

	eng, err := NewEngine(Config{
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
	secrets := NewSecretStore()
	defer secrets.Close()
	if err := secrets.Arm([]BoundCredential{{
		Name:   "ANTHROPIC_API_KEY",
		Route:  "anthropic",
		Header: "x-api-key",
		Value:  api.Secret("sk-ant-test-value"),
	}}); err != nil {
		t.Fatal(err)
	}
	fakePub := netip.AddrFrom4([4]byte{93, 184, 216, 34})
	sd := &SafeDialer{
		Addrs:    ap,
		Engine:   eng,
		Resolver: runTestResolver{"api.anthropic.com": {fakePub}},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		},
	}
	gw, err := NewGateway(GatewayOptions{
		Engine:  eng,
		Dialer:  sd,
		Secrets: secrets,
		Routes: []GatewayRouteConfig{{
			Route:    "anthropic",
			Upstream: "https://api.anthropic.com",
		}},
		TLSConfig: &tls.Config{RootCAs: upstream.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, ServerName: "example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{"model":"claude"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := roundTripViaGateway(gw, "anthropic", req)
	if err == nil {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("roundTripViaGateway unexpectedly succeeded with %d-byte SSE response (chunksSent=%d), want bounded error", len(body), chunksSent.Load())
	}
}

// Regression test for T0656 #5: non-SSE JSON judge responses when Gateway.Mint
// is enabled must be capped at classify.MaxModelResponseBytes (64 KiB) inside
// Gateway.modifyResponse rather than buffering up to 64 MiB first.
func TestRoundTripViaGatewayBoundsNonSSEJSONWithMint(t *testing.T) {
	t.Parallel()

	var bytesWritten atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		chunk := strings.Repeat("a", 8192)
		for range 128 { // 1 MiB total if uncapped
			if r.Context().Err() != nil {
				return
			}
			n, err := io.WriteString(w, chunk)
			bytesWritten.Add(int64(n))
			if err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
	}))
	defer upstream.Close()

	eng, err := NewEngine(Config{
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
	secrets := NewSecretStore()
	defer secrets.Close()
	if err := secrets.Arm([]BoundCredential{{
		Name: "ANTHROPIC_API_KEY", Route: "anthropic",
		Header: "x-api-key", Value: api.Secret("sk-ant-test-value"),
	}}); err != nil {
		t.Fatal(err)
	}
	mint, err := NewMintRegistry()
	if err != nil {
		t.Fatal(err)
	}
	defer mint.Close()
	fakePub := netip.AddrFrom4([4]byte{93, 184, 216, 34})
	sd := &SafeDialer{
		Addrs:    ap,
		Engine:   eng,
		Resolver: runTestResolver{"api.anthropic.com": {fakePub}},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		},
	}
	gw, err := NewGateway(GatewayOptions{
		Engine:    eng,
		Dialer:    sd,
		Secrets:   secrets,
		Mint:      mint,
		Routes:    []GatewayRouteConfig{{Route: "anthropic", Upstream: "https://api.anthropic.com"}},
		TLSConfig: &tls.Config{RootCAs: upstream.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, ServerName: "example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{"model":"claude"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := roundTripViaGateway(gw, "anthropic", req)
	if err == nil {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("roundTripViaGateway unexpectedly succeeded with %d-byte JSON response, want bounded error", len(body))
	}
	if !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("error = %v, want bounded response-exceeded error", err)
	}
}

func TestClassifierTransportsCloseIdleOnReloadAndShutdown(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var closedConns int
	closedCh := make(chan struct{}, 8)
	modelSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{\"decision\":\"allow\",\"reason\":\"ok\",\"scope\":\"once\"}"}}]}`)
	}))
	modelSrv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			mu.Lock()
			closedConns++
			mu.Unlock()
			select {
			case closedCh <- struct{}{}:
			default:
			}
		}
	}
	modelSrv.Start()
	defer modelSrv.Close()

	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownClassify},
		Classifier: api.ClassifierConfig{
			Judge:    api.ClassifierJudgeModel,
			Endpoint: modelSrv.URL + "/v1",
			Model:    "local-judge",
		},
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerOptions{
		Engine: eng,
		Addrs:  ap,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// RDAP transport must also carry a non-zero IdleConnTimeout.
	rdapClient := srv.buildRDAPClient()
	if tr, ok := rdapClient.Transport.(*http.Transport); !ok || tr.IdleConnTimeout <= 0 {
		t.Fatalf("RDAP transport IdleConnTimeout = %v, want > 0", tr)
	}

	// Trigger one judge call so an idle keep-alive connection sits in directLoopback.
	cl := srv.classifier()
	if cl == nil {
		t.Fatal("expected active classifier")
	}
	res := cl.Classify(context.Background(), classify.Input{Host: "docs.example.org", Port: 443})
	if res.Decision != classify.DecisionAllow {
		t.Fatalf("Classify = %+v, want allow", res)
	}

	// Reloading policy replaces the classifier and must immediately close the old idle keep-alive socket.
	if err := srv.ReloadPolicy(Config{
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownDeny},
	}); err != nil {
		t.Fatalf("ReloadPolicy: %v", err)
	}

	select {
	case <-closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("idle keep-alive connection from replaced classifier was not closed on ReloadPolicy")
	}
}

// Regression test for R2-7a-codex #8: gateway route matching for model judge
// endpoints must require complete origin match (scheme, host, effective port)
// and choose deterministically when multiple routes share an origin.
func TestGatewayRouteForURLOriginMatching(t *testing.T) {
	t.Parallel()

	eng, err := NewEngine(Config{Sandbox: SandboxConfig{Preset: PresetLocked}})
	if err != nil {
		t.Fatal(err)
	}
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := NewGateway(GatewayOptions{
		Engine: eng,
		Dialer: NewSafeDialer(ap, eng),
		Routes: []GatewayRouteConfig{
			{Route: "z-openai", Upstream: "https://api.openai.com"},
			{Route: "a-openai", Upstream: "https://api.openai.com:443"},
			{Route: "custom-port", Upstream: "https://api.openai.com:8443"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	parse := func(raw string) *url.URL {
		u, uerr := url.Parse(raw)
		if uerr != nil {
			t.Fatalf("url.Parse(%q): %v", raw, uerr)
		}
		return u
	}

	// Deterministic sorted slug for duplicate origin (https://api.openai.com:443).
	if slug, ok := gw.RouteForURL(parse("https://api.openai.com/v1/chat/completions")); !ok || slug != "a-openai" {
		t.Fatalf("RouteForURL(https:443) = (%q, %v), want (a-openai, true)", slug, ok)
	}
	// Distinct port matches its own route, not port 443.
	if slug, ok := gw.RouteForURL(parse("https://api.openai.com:8443/v1")); !ok || slug != "custom-port" {
		t.Fatalf("RouteForURL(https:8443) = (%q, %v), want (custom-port, true)", slug, ok)
	}
	// Unconfigured port and mismatched scheme must NOT match port-443 HTTPS route.
	if slug, ok := gw.RouteForURL(parse("https://api.openai.com:9443/v1")); ok {
		t.Fatalf("RouteForURL(https:9443) unexpectedly matched %q", slug)
	}
	if slug, ok := gw.RouteForURL(parse("http://api.openai.com/v1")); ok {
		t.Fatalf("RouteForURL(http:80) unexpectedly matched %q", slug)
	}
}
