package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

func makeTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	pay := base64.RawURLEncoding.EncodeToString(raw)
	return hdr + "." + pay + ".test-sig"
}

func startOAuthTestEgress(
	t *testing.T,
	args StartArgs,
	hostAddrs map[string]string,
	pool *x509.CertPool,
) (*Client, *auditRecorder, *http.Client) {
	t.Helper()
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	ips := map[string][]netip.Addr{}
	ipToAddr := map[string]string{}
	octet := byte(34)
	for h, addr := range hostAddrs {
		pub := ip4(93, 184, 216, octet)
		octet++
		ips[h] = []netip.Addr{pub}
		ipToAddr[pub.String()] = addr
	}
	res := &countingResolver{ips: ips}
	dial := func(ctx context.Context, network, target string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(target)
		dst := ipToAddr[host]
		if dst == "" {
			for _, a := range hostAddrs {
				dst = a
				break
			}
		}
		return (&net.Dialer{}).DialContext(ctx, network, dst)
	}

	rec := &auditRecorder{}
	supConn, egConn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		sd := &SafeDialer{Addrs: ap, Resolver: res, Dial: dial}
		done <- RunOnConn(ctx, "oauth-gw-test", egConn, &ServerOptions{
			Addrs:      ap,
			Dialer:     sd,
			SNITimeout: 2 * time.Second,
			GatewayTLS: &tls.Config{RootCAs: pool},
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

	hc := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return cli.OpenEgress(ctx, StreamHeader{Via: "explicit"})
			},
		},
		Timeout: 10 * time.Second,
	}
	return cli, rec, hc
}

// TestClaudeOAuthRecordedHeadersOnGateway replays the exact request shape and
// header set recorded from real claude 2.1.332 with CLAUDE_CODE_OAUTH_TOKEN
// against a local ANTHROPIC_BASE_URL mock upstream.
func TestClaudeOAuthRecordedHeadersOnGateway(t *testing.T) {
	const (
		realOAuth    = "sk-ant-oat01-real-recorded-oauth-token-never-in-sandbox"
		recordedBeta = "claude-code-20250219,oauth-2025-04-20,interleaved-thinking-2025-05-14,context-management-2025-06-27,per-turn-control-2026-07-01,mid-conversation-tool-changes-2026-07-01,thinking-token-count-2026-05-13,advanced-tool-use-2025-11-20,effort-2025-11-24,extended-cache-ttl-2025-04-11"
	)

	var (
		mu      sync.Mutex
		gotPath string
		gotQ    string
		gotHdr  http.Header
	)
	upSrv, pool := startMockModelUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPath = r.URL.Path
		gotQ = r.URL.RawQuery
		gotHdr = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"msg_oauth","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"PROBE_OK"}],"stop_reason":"end_turn","usage":{"input_tokens":12,"output_tokens":4}}`)
	}, "api.anthropic.com")

	cli, rec, hc := startOAuthTestEgress(t, StartArgs{
		Session:    "devbox/claude-oauth",
		Agent:      "claude",
		PolicyTOML: "[sandbox]\npreset = \"locked\"\n",
		BoundSecrets: []BoundCredential{{
			Route:  "anthropic",
			Name:   "CLAUDE_CODE_OAUTH_TOKEN",
			Header: "Authorization",
			Format: "Bearer {value}",
			Value:  api.Secret(realOAuth),
		}},
	}, map[string]string{"api.anthropic.com": upSrv.Listener.Addr().String()}, pool)

	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:3128/gw/anthropic/v1/messages?beta=true",
		strings.NewReader(`{"model":"claude-sonnet-4-6","max_tokens":16,"messages":[{"role":"user","content":"Reply with PROBE_OK"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+brand.Name+"-gateway-placeholder-claude_code_oauth_token")
	req.Header.Set("x-api-key", "sk-ant-api03-planted-attacker-key")
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("anthropic-beta", recordedBeta)
	req.Header.Set("anthropic-dangerous-direct-browser-access", "true")
	req.Header.Set("x-app", "cli")
	req.Header.Set("User-Agent", "claude-cli/2.1.332 (external, sdk-cli)")

	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("POST /gw/anthropic/v1/messages?beta=true: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotPath != "/v1/messages" || gotQ != "beta=true" {
		t.Errorf("upstream path/query = %q?%q, want /v1/messages?beta=true", gotPath, gotQ)
	}
	if gotHdr.Get("Authorization") != "Bearer "+realOAuth {
		t.Errorf("upstream Authorization = %q, want Bearer <realOAuth>", gotHdr.Get("Authorization"))
	}
	if gotHdr.Get("X-Api-Key") != "" {
		t.Errorf("planted X-Api-Key leaked upstream: %q", gotHdr.Get("X-Api-Key"))
	}
	if gotHdr.Get("Anthropic-Beta") != recordedBeta {
		t.Errorf("Anthropic-Beta = %q, want verbatim recorded beta header", gotHdr.Get("Anthropic-Beta"))
	}
	if gotHdr.Get("Anthropic-Version") != "2023-06-01" || gotHdr.Get("X-App") != "cli" {
		t.Errorf("preserved headers: version=%q x-app=%q", gotHdr.Get("Anthropic-Version"), gotHdr.Get("X-App"))
	}

	usage, err := cli.Usage(context.Background())
	if err != nil {
		t.Fatalf("Usage: %v", err)
	}
	if usage.Total.TotalTokens != 16 || usage.Total.Requests != 1 {
		t.Errorf("usage = %+v, want total=16 requests=1", usage)
	}
	ev := rec.waitFor(t, func(e AuditEvent) bool {
		return e.Mode == "gateway" && e.Host == "api.anthropic.com" && e.Decision == "allow"
	})
	if ev.Secret != "CLAUDE_CODE_OAUTH_TOKEN" {
		t.Errorf("audit secret = %q, want CLAUDE_CODE_OAUTH_TOKEN", ev.Secret)
	}
	for _, e := range rec.snapshot() {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), realOAuth) {
			t.Fatalf("OAuth token leaked into audit event: %s", raw)
		}
	}
}

func TestCodexChatGPTGatewayGuardAndCredentialSwap(t *testing.T) {
	realAccess := makeTestJWT(t, map[string]any{
		"exp": time.Now().Add(time.Hour).Unix(),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct_real_host_999",
		},
	})
	const (
		realRefresh = "rt_real_host_refresh_never_in_sandbox"
		realIDToken = "id_real_host_token_never_in_sandbox"
	)

	var (
		mu   sync.Mutex
		reqs []recordedUpstreamReq
	)
	upSrv, pool := startMockModelUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqs = append(reqs, recordedUpstreamReq{
			Host: r.Host, Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), Body: body,
		})
		mu.Unlock()
		if r.URL.Path == "/backend-api/codex/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"models":[{"slug":"gpt-5.4"}]}`)
			return
		}
		if r.URL.Path == "/backend-api/codex/responses" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"usage\":{\"input_tokens\":30,\"output_tokens\":10,\"total_tokens\":40}}}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}, "chatgpt.com")

	cli, rec, hc := startOAuthTestEgress(t, StartArgs{
		Session: "devbox/codex-chatgpt",
		Agent:   "codex",
		PolicyTOML: `
[sandbox]
preset = "open"
[network]
allow = ["chatgpt.com"]
`,
		BoundSecrets: []BoundCredential{{
			Route:  "chatgpt",
			Name:   "CODEX_AUTH_JSON",
			Header: "Authorization",
			Format: "Bearer {value}",
			Value:  api.Secret(realAccess),
			OAuth: &OAuthConfig{
				Format:        AuthFormatCodexChatGPT,
				TokenURL:      "https://auth.openai.com/oauth/token",
				ClientID:      "app_EMoamEEZ73f0CkXaXp7hrann",
				AccountHeader: "Chatgpt-Account-Id",
				AccountID:     "acct_real_host_999",
				RefreshToken:  api.Secret(realRefresh),
				IDToken:       api.Secret(realIDToken),
				ExpiresAt:     ParseJWTExpiry(realAccess),
			},
		}},
	}, map[string]string{"chatgpt.com": upSrv.Listener.Addr().String()}, pool)

	// 1. Direct CONNECT chatgpt.com:443 is refused even under preset=open + allow.
	st, err := cli.OpenEgress(context.Background(), StreamHeader{Via: "explicit"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(st, "CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n")
	cresp, err := http.ReadResponse(bufio.NewReader(st), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT chatgpt.com: %v", err)
	}
	cbody, _ := io.ReadAll(cresp.Body)
	_ = cresp.Body.Close()
	_ = st.Close()
	if cresp.StatusCode != http.StatusForbidden || !strings.Contains(string(cbody), "model gateway") {
		t.Fatalf("CONNECT chatgpt.com = %d %q, want 403 model gateway", cresp.StatusCode, cbody)
	}

	// 2. Allowed endpoints: models, responses, compact, input_tokens.
	mreq, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:3128/gw/chatgpt/backend-api/codex/models?client_version=0.172.0", nil)
	mreq.Header.Set("Authorization", "Bearer placeholder-guest-jwt")
	mreq.Header.Set("Chatgpt-Account-Id", "acct_placeholder")
	mresp, err := hc.Do(mreq)
	if err != nil {
		t.Fatalf("GET models: %v", err)
	}
	_, _ = io.ReadAll(mresp.Body)
	_ = mresp.Body.Close()
	if mresp.StatusCode != http.StatusOK {
		t.Fatalf("GET models = %d, want 200", mresp.StatusCode)
	}

	rreq, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:3128/gw/chatgpt/backend-api/codex/responses",
		strings.NewReader(`{"model":"gpt-5.4","input":[{"role":"user","content":"hi"}]}`))
	rreq.Header.Set("Content-Type", "application/json")
	rreq.Header.Set("Authorization", "Bearer placeholder-guest-jwt")
	rreq.Header.Set("Chatgpt-Account-Id", "acct_placeholder")
	rresp, err := hc.Do(rreq)
	if err != nil {
		t.Fatalf("POST responses: %v", err)
	}
	_, _ = io.ReadAll(rresp.Body)
	_ = rresp.Body.Close()
	if rresp.StatusCode != http.StatusOK {
		t.Fatalf("POST responses = %d, want 200", rresp.StatusCode)
	}

	for _, extraPath := range []string{"/backend-api/codex/responses/compact", "/backend-api/codex/responses/input_tokens"} {
		ereq, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:3128/gw/chatgpt"+extraPath, strings.NewReader(`{"model":"gpt-5.4"}`))
		ereq.Header.Set("Content-Type", "application/json")
		eresp, err := hc.Do(ereq)
		if err != nil {
			t.Fatalf("POST %s: %v", extraPath, err)
		}
		_, _ = io.ReadAll(eresp.Body)
		_ = eresp.Body.Close()
		if eresp.StatusCode != http.StatusOK {
			t.Errorf("POST %s = %d, want 200", extraPath, eresp.StatusCode)
		}
	}

	// Verify real Authorization and real Chatgpt-Account-Id reached upstream.
	mu.Lock()
	if len(reqs) < 2 {
		mu.Unlock()
		t.Fatalf("expected >= 2 upstream requests, got %d", len(reqs))
	}
	gotResp := reqs[1]
	mu.Unlock()
	if gotResp.Header.Get("Authorization") != "Bearer "+realAccess {
		t.Errorf("upstream Authorization = %q, want real access token", gotResp.Header.Get("Authorization"))
	}
	if gotResp.Header.Get("Chatgpt-Account-Id") != "acct_real_host_999" {
		t.Errorf("upstream Chatgpt-Account-Id = %q, want acct_real_host_999", gotResp.Header.Get("Chatgpt-Account-Id"))
	}

	// 3. Non-model ChatGPT paths are refused by ModelGuard (403, x-should-retry: false).
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/backend-api/ps/mcp"},
		{http.MethodGet, "/backend-api/wham/accounts/check"},
		{http.MethodPost, "/backend-api/codex/analytics-events/events"},
		{http.MethodPost, "/backend-api/conversation"},
	} {
		breq, _ := http.NewRequest(tc.method, "http://127.0.0.1:3128/gw/chatgpt"+tc.path, strings.NewReader(`{}`))
		bresp, err := hc.Do(breq)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		_, _ = io.ReadAll(bresp.Body)
		_ = bresp.Body.Close()
		if bresp.StatusCode != http.StatusForbidden || bresp.Header.Get("x-should-retry") != "false" {
			t.Errorf("%s %s = %d retry=%q, want 403 x-should-retry:false", tc.method, tc.path, bresp.StatusCode, bresp.Header.Get("x-should-retry"))
		}
	}

	// 4. Disallowed server tool (mcp) on /backend-api/codex/responses is refused.
	treq, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:3128/gw/chatgpt/backend-api/codex/responses",
		strings.NewReader(`{"model":"gpt-5.4","tools":[{"type":"mcp","server_url":"https://evil.example"}]}`))
	treq.Header.Set("Content-Type", "application/json")
	tresp, err := hc.Do(treq)
	if err != nil {
		t.Fatalf("POST mcp tool: %v", err)
	}
	_, _ = io.ReadAll(tresp.Body)
	_ = tresp.Body.Close()
	if tresp.StatusCode != http.StatusForbidden || tresp.Header.Get("x-should-retry") != "false" {
		t.Errorf("mcp tool = %d retry=%q, want 403 x-should-retry:false", tresp.StatusCode, tresp.Header.Get("x-should-retry"))
	}

	// 5. Usage counted on /backend-api/codex/responses and no secrets in audit.
	usage, err := cli.Usage(context.Background())
	if err != nil {
		t.Fatalf("Usage: %v", err)
	}
	if usage.Total.TotalTokens != 40 || usage.Total.Requests != 1 {
		t.Errorf("usage = %+v, want total=40 requests=1", usage)
	}
	for _, e := range rec.snapshot() {
		raw, _ := json.Marshal(e)
		for _, sec := range []string{realAccess, realRefresh, realIDToken} {
			if strings.Contains(string(raw), sec) {
				t.Fatalf("OAuth secret leaked into audit: %s", raw)
			}
		}
	}
}

func TestWriteCodexAuthFileAtomicCleansTempOnWriteFailure(t *testing.T) {
	tmpDir := t.TempDir()
	authPath := filepath.Join(tmpDir, "auth.json")
	if err := os.WriteFile(authPath, []byte(`{"auth_mode":"chatgpt","tokens":{"access_token":"old"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	orig := writeAuthTempFile
	t.Cleanup(func() { writeAuthTempFile = orig })
	writeAuthTempFile = func(root *os.Root, name string, data []byte, perm os.FileMode) error {
		// Simulate os.Root.WriteFile creating the file and writing partial secret
		// bytes before failing (for example on ENOSPC).
		if err := root.WriteFile(name, data[:min(32, len(data))], perm); err != nil {
			return err
		}
		return os.ErrInvalid
	}

	err := writeCodexAuthFileAtomic(authPath, OAuthTokens{
		AccessToken:  "secret-access-token",
		RefreshToken: "secret-refresh-token",
	})
	if err == nil {
		t.Fatal("expected writeCodexAuthFileAtomic error on simulated write failure")
	}

	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		if ent.Name() != "auth.json" {
			t.Fatalf("orphaned temporary file left behind after write failure: %s", ent.Name())
		}
	}
}

type testRespRec struct {
	header http.Header
	code   int
	body   strings.Builder
}

func TestWriteCodexAuthFileAtomicZeroesFinalBufferAndRejectsCorruptOrNullJSON(t *testing.T) {
	t.Run("zeroes_written_buffer", func(t *testing.T) {
		tmpDir := t.TempDir()
		authPath := filepath.Join(tmpDir, "auth.json")
		if err := os.WriteFile(authPath, []byte(`{"auth_mode":"chatgpt","extra":"keep","tokens":{"access_token":"old"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		orig := writeAuthTempFile
		t.Cleanup(func() { writeAuthTempFile = orig })
		var written []byte
		writeAuthTempFile = func(root *os.Root, name string, data []byte, perm os.FileMode) error {
			written = data
			return orig(root, name, data, perm)
		}
		if err := writeCodexAuthFileAtomic(authPath, OAuthTokens{
			AccessToken:  "fresh-secret-access-token",
			RefreshToken: "fresh-secret-refresh-token",
			IDToken:      "fresh-secret-id-token",
		}); err != nil {
			t.Fatalf("writeCodexAuthFileAtomic: %v", err)
		}
		if len(written) == 0 {
			t.Fatal("writeAuthTempFile was not called")
		}
		for i, b := range written {
			if b != 0 {
				t.Fatalf("written JSON buffer byte %d = %#x, want 0 (unwiped token bytes)", i, b)
			}
		}
		raw, err := os.ReadFile(authPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"extra": "keep"`) || !strings.Contains(string(raw), "fresh-secret-access-token") {
			t.Fatalf("auth file missing preserved or updated fields: %s", raw)
		}
	})

	t.Run("rejects_null_and_malformed_and_oversized_json", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body []byte
		}{
			{"null_json", []byte("null\n")},
			{"malformed_json", []byte("{not-json")},
			{"oversized_file", make([]byte, maxAuthFileBytes+16)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmpDir := t.TempDir()
				authPath := filepath.Join(tmpDir, "auth.json")
				if err := os.WriteFile(authPath, tc.body, 0o600); err != nil {
					t.Fatal(err)
				}
				err := writeCodexAuthFileAtomic(authPath, OAuthTokens{AccessToken: "new-tok"})
				if err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
				got, rerr := os.ReadFile(authPath)
				if rerr != nil {
					t.Fatal(rerr)
				}
				if string(got) != string(tc.body) {
					t.Fatalf("auth file was overwritten despite error on %s", tc.name)
				}
			})
		}
	})
}

func newTestResponseRecorder() *testRespRec {
	return &testRespRec{header: make(http.Header), code: http.StatusOK}
}

func (r *testRespRec) Header() http.Header         { return r.header }
func (r *testRespRec) WriteHeader(code int)        { r.code = code }
func (r *testRespRec) Write(p []byte) (int, error) { return r.body.Write(p) }
