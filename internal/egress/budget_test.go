package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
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
)

func TestModelBudgetAnthropicAndOpenAIRefusalAndLiveReload(t *testing.T) {
	var upstreamHits atomic.Int32
	inFlightEntered := make(chan struct{})
	releaseInFlight := make(chan struct{})

	upSrv, pool := startMockModelUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/messages/count_tokens":
			_, _ = io.WriteString(w, `{"input_tokens":500}`)
		case "/v1/messages":
			if r.URL.Query().Get("slow") == "1" {
				close(inFlightEntered)
				<-releaseInFlight
				_, _ = io.WriteString(w, `{"id":"msg_slow","model":"claude-sonnet-4-6","usage":{"input_tokens":80,"output_tokens":40}}`)
				return
			}
			_, _ = io.WriteString(w, `{"id":"msg_1","model":"claude-sonnet-4-6","usage":{"input_tokens":150,"output_tokens":60}}`)
		case "/v1/responses":
			_, _ = io.WriteString(w, `{"id":"resp_1","model":"gpt-5","usage":{"input_tokens":50,"output_tokens":20,"total_tokens":70}}`)
		case "/v1/chat/completions":
			_, _ = io.WriteString(w, `{"id":"chat_1","model":"gpt-4.1","usage":{"prompt_tokens":20,"completion_tokens":10,"total_tokens":30}}`)
		}
	}, "api.anthropic.com", "api.openai.com")

	cli, rec, hc := startGatewayTestEgress(t, StartArgs{
		Session: "devbox/auth-fix",
		PolicyTOML: `
[sandbox]
preset = "balanced"

[network]
model_budget = 250
`,
		BoundSecrets: []BoundCredential{
			{Route: "anthropic", Name: "ANTHROPIC_API_KEY", Header: "x-api-key", Value: api.Secret("k1")},
			{Route: "openai", Name: "OPENAI_API_KEY", Header: "Authorization", Format: "Bearer {value}", Value: api.Secret("k2")},
		},
	}, upSrv.Listener.Addr().String(), pool)

	// Start one slow request while usage is 0 (under budget=250).
	slowDone := make(chan int, 1)
	go func() {
		resp, err := hc.Post("http://127.0.0.1:3128/gw/anthropic/v1/messages?slow=1", "application/json", strings.NewReader(`{"model":"claude-sonnet-4-6","messages":[]}`))
		if err != nil {
			slowDone <- -1
			return
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		slowDone <- resp.StatusCode
	}()
	<-inFlightEntered

	// While slow request is in flight, a second request crosses 210 tokens (still < 250).
	resp, err := hc.Post("http://127.0.0.1:3128/gw/anthropic/v1/messages", "application/json", strings.NewReader(`{"model":"claude-sonnet-4-6","messages":[]}`))
	if err != nil {
		t.Fatalf("first anthropic request: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first anthropic status = %d, want 200", resp.StatusCode)
	}

	// Release the in-flight request: spec 17.8 says a request in flight finishes
	// even when its answer pushes cumulative usage past the budget (210 + 120 = 330 >= 250).
	close(releaseInFlight)
	if code := <-slowDone; code != http.StatusOK {
		t.Fatalf("in-flight anthropic status = %d, want 200", code)
	}

	summary, err := cli.Usage(context.Background())
	if err != nil {
		t.Fatalf("Usage: %v", err)
	}
	if summary.Total.TotalTokens != 330 || summary.Budget != 250 || summary.Total.Requests != 2 {
		t.Fatalf("Usage = %+v, want total=330 budget=250 requests=2", summary)
	}

	hitsBeforeRefusal := upstreamHits.Load()

	// Next Anthropic request must get HTTP 429 billing_error, x-should-retry: false, no Retry-After.
	resp, err = hc.Post("http://127.0.0.1:3128/gw/anthropic/v1/messages", "application/json", strings.NewReader(`{"model":"claude-sonnet-4-6","messages":[]}`))
	if err != nil {
		t.Fatalf("over-budget anthropic request: %v", err)
	}
	anthBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("over-budget anthropic status = %d, want 429 (body=%s)", resp.StatusCode, anthBody)
	}
	if resp.Header.Get("x-should-retry") != "false" {
		t.Errorf("anthropic x-should-retry = %q, want false", resp.Header.Get("x-should-retry"))
	}
	if resp.Header.Get("Retry-After") != "" {
		t.Errorf("anthropic unexpectedly set Retry-After = %q", resp.Header.Get("Retry-After"))
	}
	var anthErr struct {
		Type  string `json:"type"`
		Error struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(anthBody, &anthErr); err != nil {
		t.Fatalf("decode anthropic 429 body: %v (%s)", err, anthBody)
	}
	wantLine := fmt.Sprintf("%s: devbox/auth-fix used 330 of its 250 model tokens. Try: raise network.model_budget with %s policy edit, then %s policy apply",
		brand.Name, brand.Name, brand.Name)
	if anthErr.Type != "error" || anthErr.Error.Type != "billing_error" || anthErr.Error.Message != wantLine || !strings.HasPrefix(anthErr.RequestID, "req_") {
		t.Errorf("anthropic 429 payload = %+v, want billing_error with %q", anthErr, wantLine)
	}

	// Next OpenAI Responses and Chat requests must get HTTP 429 insufficient_quota (both type and code), x-should-retry: false, no Retry-After.
	for _, ep := range []string{"/gw/openai/v1/responses", "/gw/openai/v1/chat/completions"} {
		resp, err = hc.Post("http://127.0.0.1:3128"+ep, "application/json", strings.NewReader(`{"model":"gpt-5","input":"hi"}`))
		if err != nil {
			t.Fatalf("over-budget openai %s: %v", ep, err)
		}
		oaiBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("over-budget openai %s status = %d, want 429 (body=%s)", ep, resp.StatusCode, oaiBody)
		}
		if resp.Header.Get("x-should-retry") != "false" {
			t.Errorf("openai %s x-should-retry = %q, want false", ep, resp.Header.Get("x-should-retry"))
		}
		if resp.Header.Get("Retry-After") != "" {
			t.Errorf("openai %s unexpectedly set Retry-After = %q", ep, resp.Header.Get("Retry-After"))
		}
		var oaiErr struct {
			Error struct {
				Message string `json:"message"`
				Type    string `json:"type"`
				Param   any    `json:"param"`
				Code    string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(oaiBody, &oaiErr); err != nil {
			t.Fatalf("decode openai 429 body: %v (%s)", err, oaiBody)
		}
		if oaiErr.Error.Type != "insufficient_quota" || oaiErr.Error.Code != "insufficient_quota" || oaiErr.Error.Param != nil || oaiErr.Error.Message != wantLine {
			t.Errorf("openai %s 429 payload = %+v, want insufficient_quota with %q", ep, oaiErr, wantLine)
		}
	}

	// None of the three refused requests reached upstream.
	if got := upstreamHits.Load(); got != hitsBeforeRefusal {
		t.Errorf("upstream hits after budget refusals = %d, want %d", got, hitsBeforeRefusal)
	}

	// Verify audit event recorded model_budget refusal.
	budgetEv := rec.waitFor(t, func(e AuditEvent) bool {
		return e.Rule == "model_budget" && e.Status == http.StatusTooManyRequests && e.Decision == string(ActionDeny)
	})
	if budgetEv.BudgetUsed != 330 || budgetEv.BudgetLimit != 250 {
		t.Errorf("budget audit event = %+v, want used=330 limit=250", budgetEv)
	}

	// /v1/messages/count_tokens is free and stays allowed even over budget.
	resp, err = hc.Post("http://127.0.0.1:3128/gw/anthropic/v1/messages/count_tokens", "application/json", strings.NewReader(`{"messages":[]}`))
	if err != nil {
		t.Fatalf("count_tokens: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("count_tokens status = %d, want 200", resp.StatusCode)
	}

	// Raising network.model_budget live lets the next request through immediately (spec 17.8).
	if err := cli.Reload(context.Background(), "session = \"devbox/auth-fix\"\n[sandbox]\npreset = \"balanced\"\n[network]\nmodel_budget = 1000\n"); err != nil {
		t.Fatalf("Reload higher budget: %v", err)
	}
	resp, err = hc.Post("http://127.0.0.1:3128/gw/openai/v1/responses", "application/json", strings.NewReader(`{"model":"gpt-5","input":"after raise"}`))
	if err != nil {
		t.Fatalf("openai after raise: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("openai after budget raise status = %d, want 200", resp.StatusCode)
	}
	summary, err = cli.Usage(context.Background())
	if err != nil {
		t.Fatalf("Usage after raise: %v", err)
	}
	if summary.Total.TotalTokens != 400 || summary.Budget != 1000 {
		t.Errorf("Usage after raise = %+v, want total=400 budget=1000", summary)
	}
}

func TestUsageCutAnthropicAfterMessageStartAndSeededBudget(t *testing.T) {
	// Cut Anthropic stream AFTER message_start (with output_tokens=1) and
	// content_block_delta, BEFORE message_delta/message_stop -> must fall back
	// to estimate rather than reporting partial output_tokens=1.
	const cutAfterStart = "event: message_start\n" +
		`data: {"type":"message_start","message":{"id":"m1","model":"claude-sonnet-4-6","usage":{"input_tokens":50,"output_tokens":1}}}` + "\n\n" +
		"event: content_block_delta\n" +
		`data: {"type":"content_block_delta","delta":{"text":"partial output before disconnect"}}` + "\n\n"

	obs := newUsageObserver(WireAnthropicMessages, 40, "text/event-stream")
	obs.Write([]byte(cutAfterStart))
	got := obs.Finish()
	wantEst := int64(40+len(cutAfterStart)+3) / 4
	if !got.Estimated || got.TotalTokens != wantEst || got.Model != "claude-sonnet-4-6" {
		t.Errorf("cut Anthropic SSE = %+v, want Estimated=true TotalTokens=%d Model=claude-sonnet-4-6", got, wantEst)
	}

	// OpenAI Responses response.incomplete with cache_write_tokens -> exact usage.
	const incompleteSSE = "event: response.incomplete\n" +
		`data: {"type":"response.incomplete","response":{"model":"gpt-5","usage":{"input_tokens":120,"cache_write_tokens":30,"input_tokens_details":{"cached_tokens":20},"output_tokens":45,"output_tokens_details":{"reasoning_tokens":15},"total_tokens":165}}}` + "\n\n"
	obs2 := newUsageObserver(WireOpenAIResponses, 20, "text/event-stream")
	obs2.Write([]byte(incompleteSSE))
	got2 := obs2.Finish()
	if got2.Estimated || got2.TotalTokens != 165 || got2.CacheCreationTokens != 30 || got2.CacheReadTokens != 20 || got2.ReasoningTokens != 15 {
		t.Errorf("OpenAI response.incomplete = %+v, want exact total=165 cacheWrite=30 cached=20 reasoning=15", got2)
	}

	// Seeded InitialUsage preserves prior token counts and enforces budget on restart.
	upSrv, pool := startMockModelUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("upstream must not be called when seeded usage already reached model_budget")
		w.WriteHeader(http.StatusOK)
	}, "api.anthropic.com")
	_, _, hc := startGatewayTestEgress(t, StartArgs{
		Session:    "devbox/restored",
		PolicyTOML: "[network]\nmodel_budget = 500\n",
		BoundSecrets: []BoundCredential{
			{Route: "anthropic", Name: "ANTHROPIC_API_KEY", Header: "x-api-key", Value: api.Secret("k1")},
		},
		InitialUsage: &UsageSummary{
			Total:   TokenUsage{TotalTokens: 520, Requests: 3},
			ByModel: map[string]TokenUsage{"claude-sonnet-4-6": {Model: "claude-sonnet-4-6", TotalTokens: 520, Requests: 3}},
		},
	}, upSrv.Listener.Addr().String(), pool)

	resp, err := hc.Post("http://127.0.0.1:3128/gw/anthropic/v1/messages", "application/json", strings.NewReader(`{"model":"claude-sonnet-4-6","messages":[]}`))
	if err != nil {
		t.Fatalf("seeded over-budget request: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("seeded over-budget status = %d, want 429", resp.StatusCode)
	}
}

func TestUploadBudgetRollingWindow(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	b := NewUploadBudgetWithClock(16<<20, func() time.Time { return now })

	allowed, exceeded, used, limit := b.Consume("paste.example", 10<<20)
	if allowed != 10<<20 || exceeded || used != 10<<20 || limit != 16<<20 {
		t.Fatalf("first consume = (%d, %v, %d, %d)", allowed, exceeded, used, limit)
	}
	now = now.Add(30 * time.Minute)
	allowed, exceeded, used, _ = b.Consume("paste.example", 10<<20)
	if allowed != 6<<20 || !exceeded || used != 16<<20 {
		t.Fatalf("second consume (20MiB total against 16MiB cap) = (%d, %v, %d), want (6MiB, true, 16MiB)", allowed, exceeded, used)
	}
	// Another host has an independent budget.
	if rem, _, _, lim := b.Remaining("other.example"); !lim || rem != 16<<20 {
		t.Fatalf("other.example remaining = %d (limited=%v), want 16MiB", rem, lim)
	}
	// After 61 minutes from the first upload, the first 10 MiB expire.
	now = now.Add(31 * time.Minute)
	if rem, used2, _, _ := b.Remaining("paste.example"); rem != 10<<20 || used2 != 6<<20 {
		t.Fatalf("after 1h expiry: rem=%d used=%d, want 10MiB/6MiB", rem, used2)
	}

	// Stale hosts are pruned once the map reaches the prune threshold so
	// long-running sessions under preset=open stay bounded in memory.
	for i := range uploadBudgetPruneThreshold + 10 {
		b.Consume(fmt.Sprintf("host-%d.example", i), 1024)
	}
	now = now.Add(65 * time.Minute)
	b.Consume("fresh.example", 1024)
	b.mu.Lock()
	hostCount := len(b.hosts)
	b.mu.Unlock()
	if hostCount != 1 {
		t.Fatalf("host map len after stale prune = %d, want 1", hostCount)
	}
}

func TestUploadBudgetCapsActiveHostsWithoutResettingQuotas(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	b := NewUploadBudgetWithClock(1024, func() time.Time { return now })
	b.maxHosts = 3

	for _, h := range []string{"a.example", "b.example", "c.example"} {
		allowed, exceeded, used, _ := b.Consume(h, 512)
		if allowed != 512 || exceeded || used != 512 {
			t.Fatalf("Consume(%s) = (%d, %v, %d), want (512, false, 512)", h, allowed, exceeded, used)
		}
	}

	// Fourth distinct host within the 1-hour window is refused without adding to b.hosts.
	if rem, used, limit, limited := b.Remaining("d.example"); !limited || rem != 0 || used != 1024 || limit != 1024 {
		t.Fatalf("Remaining(d.example) at cap = (%d, %d, %d, %v), want (0, 1024, 1024, true)", rem, used, limit, limited)
	}
	if allowed, exceeded, used, limit := b.Consume("d.example", 64); allowed != 0 || !exceeded || used != 1024 || limit != 1024 {
		t.Fatalf("Consume(d.example) at cap = (%d, %v, %d, %d), want (0, true, 1024, 1024)", allowed, exceeded, used, limit)
	}
	b.mu.Lock()
	hostCount := len(b.hosts)
	b.mu.Unlock()
	if hostCount != 3 {
		t.Fatalf("host map len at cap = %d, want 3", hostCount)
	}

	// Existing hosts keep their live accounting (quotas are never reset by cap pressure).
	if rem, used, _, _ := b.Remaining("a.example"); rem != 512 || used != 512 {
		t.Fatalf("Remaining(a.example) = (%d, %d), want (512, 512)", rem, used)
	}
	if allowed, exceeded, used, _ := b.Consume("a.example", 600); allowed != 512 || !exceeded || used != 1024 {
		t.Fatalf("Consume(a.example) remaining = (%d, %v, %d), want (512, true, 1024)", allowed, exceeded, used)
	}

	// After the 1-hour window expires, stale hosts are pruned and new hosts succeed again.
	now = now.Add(61 * time.Minute)
	if allowed, exceeded, used, _ := b.Consume("d.example", 64); allowed != 64 || exceeded || used != 64 {
		t.Fatalf("Consume(d.example) after expiry = (%d, %v, %d), want (64, false, 64)", allowed, exceeded, used)
	}
	b.mu.Lock()
	hostCount = len(b.hosts)
	b.mu.Unlock()
	if hostCount != 1 {
		t.Fatalf("host map len after expiry prune = %d, want 1", hostCount)
	}
}

func TestUploadBudgetStopsConnectAndHTTPUploads(t *testing.T) {
	// P2.7 acceptance: an upload of 20 MiB to a granted paste site stops at 16 MiB
	// (default upload_budget), and subsequent requests to that host are refused
	// with a Try: hint until upload_budget is raised.
	var received atomic.Int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var acceptWG sync.WaitGroup
	acceptWG.Add(1)
	go func() {
		defer acceptWG.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				n, _ := io.Copy(io.Discard, conn)
				received.Add(n)
			}(c)
		}
	}()

	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	fakePub := ip4(93, 184, 216, 34)
	res := &countingResolver{ips: map[string][]netip.Addr{
		"paste.example": {fakePub},
		"other.example": {fakePub},
	}}
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
	}

	rec := &auditRecorder{}
	supConn, egConn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		sd := &SafeDialer{Addrs: ap, Resolver: res, Dial: dial}
		done <- RunOnConn(ctx, "upload-budget-test", egConn, &ServerOptions{
			Addrs:  ap,
			Dialer: sd,
		})
	}()

	cli, err := NewClient(ctx, supConn, StartArgs{
		Session: "devbox/paste",
		PolicyTOML: `
[sandbox]
preset = "locked"
[network]
allow = ["paste.example:8080", "other.example:8080"]
`,
	}, rec.add)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cli.Close()
		<-done
		_ = ln.Close()
		acceptWG.Wait()
	})

	// 1. Open CONNECT tunnel to paste.example:8080 and try to upload 20 MiB.
	st, err := cli.OpenEgress(ctx, StreamHeader{Via: "explicit"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(st, "CONNECT paste.example:8080 HTTP/1.1\r\nHost: paste.example:8080\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(st), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT err=%v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status=%d", resp.StatusCode)
	}
	payload := bytes.Repeat([]byte("A"), 20<<20)
	written, werr := st.Write(payload)
	_ = st.Close()
	if werr == nil && written == len(payload) {
		t.Fatalf("expected 20 MiB upload to be stopped at 16 MiB cap, but all %d bytes wrote cleanly", written)
	}

	ev := rec.waitFor(t, func(e AuditEvent) bool {
		return e.Rule == "upload_budget" && e.Host == "paste.example" && e.Decision == string(ActionDeny)
	})
	if ev.Up != api.DefaultUploadBudgetBytes || ev.BudgetLimit != api.DefaultUploadBudgetBytes {
		t.Errorf("upload_budget audit event = %+v, want Up=16MiB BudgetLimit=16MiB", ev)
	}
	// Wait briefly for receiver goroutine to finish draining closed socket.
	deadline := time.Now().Add(2 * time.Second)
	for received.Load() > api.DefaultUploadBudgetBytes && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := received.Load(); got > api.DefaultUploadBudgetBytes {
		t.Errorf("upstream received %d bytes, exceeds 16 MiB cap", got)
	}

	// 2. Subsequent CONNECT to paste.example:8080 is refused immediately with 403 and Try: hint.
	st2, err := cli.OpenEgress(ctx, StreamHeader{Via: "explicit"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(st2, "CONNECT paste.example:8080 HTTP/1.1\r\nHost: paste.example:8080\r\n\r\n")
	resp2, err := http.ReadResponse(bufio.NewReader(st2), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("second CONNECT read response: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	_ = st2.Close()
	if resp2.StatusCode != http.StatusForbidden || !strings.Contains(string(body2), "Try:") || !strings.Contains(string(body2), "upload_budget") {
		t.Errorf("second CONNECT = %d %q, want 403 with upload_budget and Try: hint", resp2.StatusCode, body2)
	}

	// 3. Raising upload_budget live via policy.reload lets paste.example connect again.
	if err := cli.Reload(ctx, "[sandbox]\npreset = \"locked\"\n[network]\nallow = [\"paste.example:8080\"]\nupload_budget = \"32M\"\n"); err != nil {
		t.Fatalf("Reload upload_budget=32M: %v", err)
	}
	st3, err := cli.OpenEgress(ctx, StreamHeader{Via: "explicit"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(st3, "CONNECT paste.example:8080 HTTP/1.1\r\nHost: paste.example:8080\r\n\r\n")
	resp3, err := http.ReadResponse(bufio.NewReader(st3), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT after raise err=%v", err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT after raise status=%d, want 200", resp3.StatusCode)
	}
	_ = st3.Close()
}

func TestUploadBudgetHTTPForwardProxy(t *testing.T) {
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upSrv.Close)

	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	fakePub := ip4(93, 184, 216, 34)
	res := &countingResolver{ips: map[string][]netip.Addr{"upload.example": {fakePub}}}
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upSrv.Listener.Addr().String())
	}
	eng, err := NewEngine(Config{
		Session: "devbox/http-up",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"upload.example:80"}, UploadBudget: "4K"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerOptions{
		Engine: eng,
		Addrs:  ap,
		Dialer: &SafeDialer{Addrs: ap, Resolver: res, Dial: dial},
	})
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(srv)
	t.Cleanup(proxySrv.Close)

	proxyURL, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}

	// 2 KiB POST succeeds.
	resp, err := hc.Post("http://upload.example/put", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("x"), 2048)))
	if err != nil {
		t.Fatalf("2KiB POST: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("2KiB POST status = %d, want 200", resp.StatusCode)
	}

	// 4 KiB POST pushes total to 6 KiB > 4 KiB cap -> refused with 403 and Try: hint.
	resp, err = hc.Post("http://upload.example/put", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("y"), 4096)))
	if err != nil {
		t.Fatalf("4KiB POST: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "Try:") {
		t.Errorf("4KiB POST = %d %q, want 403 with Try: hint", resp.StatusCode, body)
	}
}

func TestUploadBudgetEarlyUpstreamResponseRefused(t *testing.T) {
	// An upstream that writes 200 OK after reading only the permitted prefix
	// (without waiting for EOF on the rest of the body) must not mask a tripped
	// uploadBudgetReader behind HTTP 200.
	var received atomic.Int64
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 1024)
		n, _ := io.ReadFull(r.Body, buf)
		received.Add(int64(n))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "early-ok")
	}))
	t.Cleanup(upSrv.Close)

	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	fakePub := ip4(93, 184, 216, 34)
	res := &countingResolver{ips: map[string][]netip.Addr{"early.example": {fakePub}}}
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upSrv.Listener.Addr().String())
	}
	eng, err := NewEngine(Config{
		Session: "devbox/http-early",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"early.example:80"}, UploadBudget: "1K"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerOptions{
		Engine: eng,
		Addrs:  ap,
		Dialer: &SafeDialer{Addrs: ap, Resolver: res, Dial: dial},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	proxySrv := httptest.NewServer(srv)
	t.Cleanup(proxySrv.Close)

	proxyURL, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}

	resp, err := hc.Post("http://early.example/put", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("z"), 2048)))
	if err != nil {
		t.Fatalf("early-reply POST: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "upload budget") {
		t.Fatalf("early-reply POST = %d %q, want 403 upload budget", resp.StatusCode, string(body))
	}
	if got := received.Load(); got > 1024 {
		t.Fatalf("upstream received %d bytes, want <= 1024", got)
	}
}

func TestUploadBudgetInterceptedHTTPSAndTransparent(t *testing.T) {
	// 1. Intercepted HTTPS: POST body exceeding upload_budget stops mid-stream
	// with HTTP 403, Try: hint and upload_budget audit line; raising budget allows retries.
	upCA, err := NewSessionCA()
	if err != nil {
		t.Fatal(err)
	}
	upSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	upSrv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return upCA.LeafForHost(chi.ServerName)
		},
	}
	upSrv.StartTLS()
	t.Cleanup(upSrv.Close)

	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	fakePub := ip4(93, 184, 216, 34)
	res := &countingResolver{ips: map[string][]netip.Addr{"paste.example": {fakePub}}}
	rec := &auditRecorder{}
	eng, err := NewEngine(Config{
		Session: "devbox/intercept-up",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"POST paste.example/upload"}, UploadBudget: "4K"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerOptions{
		Engine: eng,
		Addrs:  ap,
		Dialer: &SafeDialer{
			Addrs:    ap,
			Resolver: res,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, upSrv.Listener.Addr().String())
			},
		},
		UpstreamTLS: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: upCA.CertPool()},
		Audit:       rec.add,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	proxySrv := httptest.NewServer(srv)
	t.Cleanup(proxySrv.Close)
	proxyURL, _ := url.Parse(proxySrv.URL)
	hc := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: srv.CA.CertPool()},
		},
	}

	resp, err := hc.Post("https://paste.example/upload", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("a"), 2048)))
	if err != nil {
		t.Fatalf("2KiB intercepted POST: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("2KiB intercepted POST status = %d, want 200", resp.StatusCode)
	}

	resp, err = hc.Post("https://paste.example/upload", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("b"), 4096)))
	if err != nil {
		t.Fatalf("4KiB intercepted POST: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "Try:") {
		t.Fatalf("4KiB intercepted POST = %d %q, want 403 with Try: hint", resp.StatusCode, body)
	}
	rec.waitFor(t, func(e AuditEvent) bool {
		return e.Rule == "upload_budget" && e.Mode == string(ModeIntercept) && e.Decision == string(ActionDeny)
	})

	// 2. Transparent splice (microVM path): upload stops at budget and emits upload_budget audit.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var gotBytes atomic.Int64
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				n, _ := io.Copy(io.Discard, conn)
				gotBytes.Add(n)
			}(c)
		}
	}()

	tRec := &auditRecorder{}
	tEng, err := NewEngine(Config{
		Session: "devbox/trans-up",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"paste.example:8080"}, UploadBudget: "4K"},
	})
	if err != nil {
		t.Fatal(err)
	}
	tSrv, err := NewServer(ServerOptions{
		Engine: tEng,
		Addrs:  ap,
		Dialer: &SafeDialer{
			Addrs:    ap,
			Resolver: res,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
			},
		},
		Audit: tRec.add,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tSrv.Close)

	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tSrv.HandleTransparent(context.Background(), c2, "paste.example", 8080)
	}()
	_ = c1.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, _ = c1.Write(bytes.Repeat([]byte("z"), 64<<10))
	_ = c1.Close()
	<-done

	tRec.waitFor(t, func(e AuditEvent) bool {
		return e.Rule == "upload_budget" && e.Host == "paste.example" && e.Decision == string(ActionDeny)
	})
	if got := gotBytes.Load(); got > 4<<10 {
		t.Errorf("transparent upstream received %d bytes, exceeds 4 KiB cap", got)
	}
}

// Regression test for T0656 #12: atHostCapLocked must not rescan every tracked
// host on every unknown-host Remaining/Consume call once at cap, while still
// reclaiming expired hosts after the rolling 1h window passes.
func TestUploadBudgetAtHostCapThrottlesPruneAndStillReclaims(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	b := NewUploadBudgetWithClock(1024, func() time.Time { return now })
	b.maxHosts = 16

	for i := range 16 {
		host := fmt.Sprintf("h%d.example", i)
		if _, exceeded, _, _ := b.Consume(host, 10); exceeded {
			t.Fatalf("initial Consume(%s) exceeded unexpectedly", host)
		}
	}

	// Repeated unknown-host checks while all 16 entries are live must trigger at
	// most 1 full prune sweep, not O(N) per call.
	for i := range 200 {
		host := fmt.Sprintf("overflow-%d.example", i)
		if _, _, _, limited := b.Remaining(host); !limited {
			t.Fatalf("Remaining(%s) not limited", host)
		}
		if _, exceeded, _, _ := b.Consume(host, 1); !exceeded {
			t.Fatalf("Consume(%s) allowed past host cap", host)
		}
	}
	b.mu.Lock()
	sweepsBeforeExpiry := b.pruneCount
	b.mu.Unlock()
	if sweepsBeforeExpiry != 1 {
		t.Fatalf("pruneCount across 400 cap-hit calls = %d, want 1", sweepsBeforeExpiry)
	}

	// Once the 1-hour rolling window passes, expired hosts are reclaimed immediately.
	now = now.Add(uploadBudgetWindow + 2*time.Second)
	if _, exceeded, _, _ := b.Consume("reclaimed.example", 10); exceeded {
		t.Fatal("Consume after 1h expiry failed to reclaim expired hosts at cap")
	}
}

func TestUsageTrackerBoundsModelsAndNameLength(t *testing.T) {
	t.Parallel()

	u := NewUsageTracker()
	const nModels = 600
	longSuffix := strings.Repeat("m", 400)
	for i := range nModels {
		u.Add(TokenUsage{
			Model:        fmt.Sprintf("model-%04d-%s", i, longSuffix),
			InputTokens:  2,
			OutputTokens: 3,
			TotalTokens:  5,
		})
	}
	snap := u.Snapshot()
	if snap.Total.TotalTokens != nModels*5 {
		t.Fatalf("Total.TotalTokens = %d, want %d", snap.Total.TotalTokens, nModels*5)
	}
	if len(snap.ByModel) > 256 {
		t.Fatalf("len(ByModel) = %d, want <= 256", len(snap.ByModel))
	}
	var sumByModel int64
	for k, v := range snap.ByModel {
		if len(k) > 128 || len(v.Model) > 128 {
			t.Fatalf("model name exceeded 128-byte cap: len(key)=%d len(Model)=%d", len(k), len(v.Model))
		}
		sumByModel += v.TotalTokens
	}
	if sumByModel != snap.Total.TotalTokens {
		t.Fatalf("sum(ByModel.TotalTokens) = %d, want %d", sumByModel, snap.Total.TotalTokens)
	}
	if _, hasOther := snap.ByModel["other"]; !hasOther {
		t.Fatalf("expected overflow bucket %q in ByModel", "other")
	}

	// Seed must enforce the exact same bounds and preserve totals.
	seedMap := make(map[string]TokenUsage, nModels)
	for i := range nModels {
		name := fmt.Sprintf("seed-%04d-%s", i, longSuffix)
		seedMap[name] = TokenUsage{Model: name, InputTokens: 1, OutputTokens: 1, TotalTokens: 2}
	}
	u2 := NewUsageTracker()
	u2.Seed(UsageSummary{
		Total:   TokenUsage{InputTokens: nModels, OutputTokens: nModels, TotalTokens: nModels * 2},
		ByModel: seedMap,
	})
	snap2 := u2.Snapshot()
	if len(snap2.ByModel) > 256 {
		t.Fatalf("seeded len(ByModel) = %d, want <= 256", len(snap2.ByModel))
	}
	var sumSeed int64
	for k, v := range snap2.ByModel {
		if len(k) > 128 || len(v.Model) > 128 {
			t.Fatalf("seeded model name exceeded 128-byte cap: len(key)=%d len(Model)=%d", len(k), len(v.Model))
		}
		sumSeed += v.TotalTokens
	}
	if sumSeed != nModels*2 || snap2.Total.TotalTokens != nModels*2 {
		t.Fatalf("seeded totals = (sum=%d, total=%d), want %d", sumSeed, snap2.Total.TotalTokens, nModels*2)
	}
}
