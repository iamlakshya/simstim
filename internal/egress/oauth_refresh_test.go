package egress

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
)

func TestCodexOAuthRefreshProactiveReactiveSingleFlightAndHostWriteBack(t *testing.T) {
	// Token 1: expires in 60s (within 5m proactive refresh skew).
	tok1 := makeTestJWT(t, map[string]any{
		"exp":                         time.Now().Add(60 * time.Second).Unix(),
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct_v1"},
	})
	// Token 2: valid for 1h (returned on proactive refresh).
	tok2 := makeTestJWT(t, map[string]any{
		"exp":                         time.Now().Add(time.Hour).Unix(),
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct_v2"},
	})
	// Token 3: valid for 2h (returned on reactive 401 refresh).
	tok3 := makeTestJWT(t, map[string]any{
		"exp":                         time.Now().Add(2 * time.Hour).Unix(),
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct_v3"},
	})

	const (
		ref1 = "rt_initial_token_1"
		ref2 = "rt_rotated_token_2"
		ref3 = "rt_rotated_token_3"
	)

	// Pre-existing host auth.json with extra user field that must be preserved.
	tmpDir := t.TempDir()
	authPath := filepath.Join(tmpDir, "auth.json")
	lockPath := filepath.Join(tmpDir, "chatgpt.lock")
	initialJSON := fmt.Sprintf(`{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"custom_field":"keep-me","tokens":{"access_token":%q,"refresh_token":%q,"id_token":"id_v1","account_id":"acct_v1"}}`, tok1, ref1)
	if err := os.WriteFile(authPath, []byte(initialJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		refreshCalls atomic.Int32
		phase        atomic.Int32 // 0=accept tok2, 1=401 on tok2 & accept tok3, 2=fail refresh
		lastRefresh  sync.Mutex
		refreshReqs  []oauthRefreshPayload
	)

	upSrv, pool := startMockModelUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "auth.openai.com" && r.URL.Path == "/oauth/token" {
			n := refreshCalls.Add(1)
			raw, _ := io.ReadAll(r.Body)
			var p oauthRefreshPayload
			_ = json.Unmarshal(raw, &p)
			lastRefresh.Lock()
			refreshReqs = append(refreshReqs, p)
			lastRefresh.Unlock()

			if phase.Load() == 2 {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"refresh_token_reused"}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  tok2,
					"refresh_token": ref2,
					"id_token":      "id_v2",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  tok3,
				"refresh_token": ref3,
				"id_token":      "id_v3",
			})
			return
		}
		// chatgpt.com upstream
		auth := r.Header.Get("Authorization")
		acct := r.Header.Get("Chatgpt-Account-Id")
		wantTok := tok2
		wantAcct := "acct_v2"
		if phase.Load() >= 1 {
			wantTok = tok3
			wantAcct = "acct_v3"
		}
		if auth != "Bearer "+wantTok || acct != wantAcct {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"detail":"token expired"}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":"resp_ok","echo_len":%d,"usage":{"input_tokens":5,"output_tokens":5,"total_tokens":10}}`, len(body))
	}, "chatgpt.com", "auth.openai.com")

	cli, _, hc := startOAuthTestEgress(t, StartArgs{
		Session:    "devbox/codex-refresh",
		Agent:      "codex",
		PolicyTOML: "[sandbox]\npreset = \"locked\"\n",
		BoundSecrets: []BoundCredential{{
			Route:  "chatgpt",
			Name:   "CODEX_AUTH_JSON",
			Header: "Authorization",
			Format: "Bearer {value}",
			Value:  api.Secret(tok1),
			OAuth: &OAuthConfig{
				Format:        AuthFormatCodexChatGPT,
				TokenURL:      "https://auth.openai.com/oauth/token",
				ClientID:      "app_EMoamEEZ73f0CkXaXp7hrann",
				AccountHeader: "Chatgpt-Account-Id",
				AccountID:     "acct_v1",
				RefreshToken:  api.Secret(ref1),
				IDToken:       "id_v1",
				ExpiresAt:     ParseJWTExpiry(tok1),
				AuthFile:      authPath,
				LockFile:      lockPath,
			},
		}},
	}, map[string]string{
		"chatgpt.com":     upSrv.Listener.Addr().String(),
		"auth.openai.com": upSrv.Listener.Addr().String(),
	}, pool)

	// 1. Proactive refresh before expiry + host auth.json atomic write-back.
	reqBody := `{"model":"gpt-5.4","input":"proactive"}`
	resp, err := hc.Post("http://127.0.0.1:3128/gw/chatgpt/backend-api/codex/responses", "application/json", strings.NewReader(reqBody))
	if err != nil {
		t.Fatalf("proactive POST: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), `"echo_len":39`) {
		t.Fatalf("proactive response = %d %s", resp.StatusCode, b)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("refresh calls = %d, want 1", refreshCalls.Load())
	}
	// Verify host auth.json was updated with tok2/ref2 and kept custom_field.
	diskToks, err := ReadCodexAuthFile(authPath)
	if err != nil {
		t.Fatalf("ReadCodexAuthFile after refresh: %v", err)
	}
	if string(diskToks.AccessToken) != tok2 || string(diskToks.RefreshToken) != ref2 || diskToks.AccountID != "acct_v2" {
		t.Fatalf("disk tokens after refresh = %+v, want tok2/ref2/acct_v2", diskToks)
	}
	rawDisk, _ := os.ReadFile(authPath)
	if !strings.Contains(string(rawDisk), `"custom_field": "keep-me"`) {
		t.Errorf("host auth.json lost unknown field: %s", rawDisk)
	}
	if fi, err := os.Stat(authPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("host auth.json mode = %v err=%v, want 0600", fi.Mode().Perm(), err)
	}

	// 2. Reactive 401 refresh-and-retry under single-flight concurrency (8 goroutines).
	phase.Store(1)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := fmt.Sprintf(`{"model":"gpt-5.4","input":"concurrent-%d"}`, idx)
			r, err := hc.Post("http://127.0.0.1:3128/gw/chatgpt/backend-api/codex/responses", "application/json", strings.NewReader(payload))
			if err != nil {
				errs <- err
				return
			}
			body, _ := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if r.StatusCode != http.StatusOK || !strings.Contains(string(body), fmt.Sprintf(`"echo_len":%d`, len(payload))) {
				errs <- fmt.Errorf("worker %d: status=%d body=%s", idx, r.StatusCode, body)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	// All 8 concurrent 401s must trigger exactly ONE additional refresh call!
	if got := refreshCalls.Load(); got != 2 {
		t.Fatalf("refresh calls after 8 concurrent 401s = %d, want 2", got)
	}
	lastRefresh.Lock()
	if len(refreshReqs) != 2 || refreshReqs[0].RefreshToken != ref1 || refreshReqs[0].RefreshReason != "proactive_expiry" ||
		refreshReqs[1].RefreshToken != ref2 || refreshReqs[1].RefreshReason != "unauthorized" || refreshReqs[1].GrantType != "refresh_token" {
		t.Errorf("refresh payloads = %+v", refreshReqs)
	}
	lastRefresh.Unlock()

	// 3. Cross-session flock adoption: simulate another session rotating auth.json on disk,
	// then re-arm with stale tok1 and verify gateway adopts tok3 from disk WITHOUT calling /oauth/token.
	if err := cli.ArmSecrets(context.Background(), []BoundCredential{{
		Route:  "chatgpt",
		Name:   "CODEX_AUTH_JSON",
		Header: "Authorization",
		Format: "Bearer {value}",
		Value:  api.Secret(tok1),
		OAuth: &OAuthConfig{
			Format:        AuthFormatCodexChatGPT,
			TokenURL:      "https://auth.openai.com/oauth/token",
			ClientID:      "app_EMoamEEZ73f0CkXaXp7hrann",
			AccountHeader: "Chatgpt-Account-Id",
			AccountID:     "acct_v1",
			RefreshToken:  api.Secret(ref1),
			ExpiresAt:     ParseJWTExpiry(tok1),
			AuthFile:      authPath,
			LockFile:      lockPath,
		},
	}}); err != nil {
		t.Fatalf("re-arm stale: %v", err)
	}
	resp3, err := hc.Post("http://127.0.0.1:3128/gw/chatgpt/backend-api/codex/responses", "application/json", strings.NewReader(`{"model":"gpt-5.4","input":"adopt"}`))
	if err != nil {
		t.Fatalf("adopt POST: %v", err)
	}
	_, _ = io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("adopt status = %d, want 200", resp3.StatusCode)
	}
	if got := refreshCalls.Load(); got != 2 {
		t.Fatalf("adopt should not have called /oauth/token, calls = %d", got)
	}

	// 4. Laptop memory-only mode (AuthFile == "") + failed refresh -> non-retriable 401 with Try: hint.
	phase.Store(2)
	if err := os.Remove(authPath); err != nil {
		t.Fatal(err)
	}
	if err := cli.ArmSecrets(context.Background(), []BoundCredential{{
		Route:  "chatgpt",
		Name:   "CODEX_AUTH_JSON",
		Header: "Authorization",
		Format: "Bearer {value}",
		Value:  api.Secret(tok2),
		OAuth: &OAuthConfig{
			Format:        AuthFormatCodexChatGPT,
			TokenURL:      "https://auth.openai.com/oauth/token",
			ClientID:      "app_EMoamEEZ73f0CkXaXp7hrann",
			AccountHeader: "Chatgpt-Account-Id",
			AccountID:     "acct_v2",
			RefreshToken:  api.Secret(ref2),
			ExpiresAt:     time.Now().Add(time.Hour).Unix(),
			// AuthFile empty: memory-only!
		},
	}}); err != nil {
		t.Fatalf("re-arm memory-only: %v", err)
	}
	resp4, err := hc.Post("http://127.0.0.1:3128/gw/chatgpt/backend-api/codex/responses", "application/json", strings.NewReader(`{"model":"gpt-5.4","input":"fail"}`))
	if err != nil {
		t.Fatalf("failed-refresh POST: %v", err)
	}
	body4, _ := io.ReadAll(resp4.Body)
	_ = resp4.Body.Close()
	if resp4.StatusCode != http.StatusUnauthorized || resp4.Header.Get("x-should-retry") != "false" || !strings.Contains(string(body4), "Try:") {
		t.Fatalf("failed refresh = %d retry=%q body=%s", resp4.StatusCode, resp4.Header.Get("x-should-retry"), body4)
	}
	if _, err := os.Stat(authPath); !os.IsNotExist(err) {
		t.Fatalf("memory-only refresh created a file on disk: %v", err)
	}
}

func TestCodexOAuthPolicyDenyBlocksRefreshAndStoreCloseZeroesTokens(t *testing.T) {
	expiredTok := makeTestJWT(t, map[string]any{
		"exp":                         time.Now().Add(-time.Minute).Unix(),
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct_1"},
	})
	var authHit atomic.Bool
	upSrv, pool := startMockModelUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "auth.openai.com" {
			authHit.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}, "chatgpt.com", "auth.openai.com")

	_, _, hc := startOAuthTestEgress(t, StartArgs{
		Session: "devbox/codex-deny-auth",
		Agent:   "codex",
		PolicyTOML: `
[sandbox]
preset = "locked"
[lock]
deny = ["auth.openai.com"]
`,
		BoundSecrets: []BoundCredential{{
			Route:  "chatgpt",
			Name:   "CODEX_AUTH_JSON",
			Header: "Authorization",
			Format: "Bearer {value}",
			Value:  api.Secret(expiredTok),
			OAuth: &OAuthConfig{
				Format:        AuthFormatCodexChatGPT,
				TokenURL:      "https://auth.openai.com/oauth/token",
				ClientID:      "app_EMoamEEZ73f0CkXaXp7hrann",
				AccountHeader: "Chatgpt-Account-Id",
				AccountID:     "acct_1",
				RefreshToken:  "rt_secret_val",
				ExpiresAt:     ParseJWTExpiry(expiredTok),
			},
		}},
	}, map[string]string{
		"chatgpt.com":     upSrv.Listener.Addr().String(),
		"auth.openai.com": upSrv.Listener.Addr().String(),
	}, pool)

	resp, err := hc.Post("http://127.0.0.1:3128/gw/chatgpt/backend-api/codex/responses", "application/json", strings.NewReader(`{"model":"gpt-5.4"}`))
	if err != nil {
		t.Fatalf("POST with denied auth.openai.com: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), "denied by policy") {
		t.Fatalf("denied refresh = %d body=%s", resp.StatusCode, body)
	}
	if authHit.Load() {
		t.Fatal("auth.openai.com was contacted despite [lock] deny")
	}

	// Verify SecretStore.RedactMap covers access, refresh and id tokens and Close() zeroes all three.
	st := NewSecretStore()
	if err := st.Arm([]BoundCredential{{
		Route:  "chatgpt",
		Name:   "CODEX_AUTH_JSON",
		Header: "Authorization",
		Format: "Bearer {value}",
		Value:  "acc-secret-12345",
		OAuth: &OAuthConfig{
			Format:        AuthFormatCodexChatGPT,
			TokenURL:      "https://auth.openai.com/oauth/token",
			ClientID:      "app_EMoamEEZ73f0CkXaXp7hrann",
			AccountHeader: "Chatgpt-Account-Id",
			AccountID:     "acct_1",
			RefreshToken:  "ref-secret-67890",
			IDToken:       "id-secret-abcde",
		},
	}}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	rm := st.RedactMap()
	for name, wantVal := range map[string]string{
		"CODEX_AUTH_JSON":         "acc-secret-12345",
		"CODEX_AUTH_JSON_REFRESH": "ref-secret-67890",
		"CODEX_AUTH_JSON_ID":      "id-secret-abcde",
	} {
		if rm[name] != wantVal {
			t.Errorf("RedactMap[%q] = %q, want %q (full=%+v)", name, rm[name], wantVal, rm)
		}
	}
	sc := st.storedForRoute("chatgpt")
	accBuf, refBuf, idBuf := sc.value, sc.refreshToken, sc.idToken
	st.Close()
	for name, buf := range map[string][]byte{"access": accBuf, "refresh": refBuf, "id": idBuf} {
		for _, b := range buf {
			if b != 0 {
				t.Fatalf("%s token slice not zeroed on Close()", name)
			}
		}
	}
}

func TestOAuthRefreshDoesNotRaceOrClobberReArmedCredential(t *testing.T) {
	expiredA := makeTestJWT(t, map[string]any{
		"exp":                         time.Now().Add(-time.Minute).Unix(),
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct_a1"},
	})
	refreshedA := makeTestJWT(t, map[string]any{
		"exp":                         time.Now().Add(time.Hour).Unix(),
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct_a2"},
	})
	expiredB := makeTestJWT(t, map[string]any{
		"exp":                         time.Now().Add(-time.Minute).Unix(),
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct_b1"},
	})
	refreshedB := makeTestJWT(t, map[string]any{
		"exp":                         time.Now().Add(time.Hour).Unix(),
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct_b2"},
	})

	tmpDir := t.TempDir()
	authPath := filepath.Join(tmpDir, "auth.json")
	initialAJSON := fmt.Sprintf(`{"auth_mode":"chatgpt","tokens":{"access_token":%q,"refresh_token":"rt_a1","account_id":"acct_a1"}}`, expiredA)
	if err := os.WriteFile(authPath, []byte(initialAJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		inFlight        atomic.Int32
		maxConcurrent   atomic.Int32
		refreshStartedA = make(chan struct{})
		releaseRefreshA = make(chan struct{})
		onceA           sync.Once
		authMu          sync.Mutex
		lastChatGPTAuth string
	)

	upSrv, pool := startMockModelUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "auth.openai.com" && r.URL.Path == "/oauth/token" {
			cur := inFlight.Add(1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)

			var p oauthRefreshPayload
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &p)
			w.Header().Set("Content-Type", "application/json")
			if p.RefreshToken == "rt_a1" {
				onceA.Do(func() { close(refreshStartedA) })
				<-releaseRefreshA
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  refreshedA,
					"refresh_token": "rt_a2",
					"id_token":      "id_a2",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  refreshedB,
				"refresh_token": "rt_b2",
				"id_token":      "id_b2",
			})
			return
		}
		authMu.Lock()
		lastChatGPTAuth = r.Header.Get("Authorization")
		authMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"resp_ok","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}`)
	}, "chatgpt.com", "auth.openai.com")

	cli, _, hc := startOAuthTestEgress(t, StartArgs{
		Session:    "devbox/oauth-rearm",
		Agent:      "codex",
		PolicyTOML: "[sandbox]\npreset = \"locked\"\n",
		BoundSecrets: []BoundCredential{{
			Route:  "chatgpt",
			Name:   "ACCOUNT_A",
			Header: "Authorization",
			Format: "Bearer {value}",
			Value:  api.Secret(expiredA),
			OAuth: &OAuthConfig{
				Format:        AuthFormatCodexChatGPT,
				TokenURL:      "https://auth.openai.com/oauth/token",
				ClientID:      "app_EMoamEEZ73f0CkXaXp7hrann",
				AccountHeader: "Chatgpt-Account-Id",
				AccountID:     "acct_a1",
				RefreshToken:  "rt_a1",
				ExpiresAt:     ParseJWTExpiry(expiredA),
				AuthFile:      authPath,
			},
		}},
	}, map[string]string{
		"chatgpt.com":     upSrv.Listener.Addr().String(),
		"auth.openai.com": upSrv.Listener.Addr().String(),
	}, pool)

	// Start request 1 (Account A), which enters /oauth/token and blocks.
	errA := make(chan error, 1)
	go func() {
		resp, err := hc.Post("http://127.0.0.1:3128/gw/chatgpt/backend-api/codex/responses", "application/json", strings.NewReader(`{"model":"gpt-5.4","input":"req-a"}`))
		if err != nil {
			errA <- err
			return
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		errA <- nil
	}()

	select {
	case <-refreshStartedA:
	case <-time.After(5 * time.Second):
		t.Fatal("Account A refresh never started")
	}

	// While Account A's refresh is in flight, re-arm with Account B (valid token first
	// to check clobbering, then also launch a concurrent refresh with expired B).
	if err := cli.ArmSecrets(context.Background(), []BoundCredential{{
		Route:  "chatgpt",
		Name:   "ACCOUNT_B",
		Header: "Authorization",
		Format: "Bearer {value}",
		Value:  api.Secret(expiredB),
		OAuth: &OAuthConfig{
			Format:        AuthFormatCodexChatGPT,
			TokenURL:      "https://auth.openai.com/oauth/token",
			ClientID:      "app_EMoamEEZ73f0CkXaXp7hrann",
			AccountHeader: "Chatgpt-Account-Id",
			AccountID:     "acct_b1",
			RefreshToken:  "rt_b1",
			ExpiresAt:     ParseJWTExpiry(expiredB),
		},
	}}); err != nil {
		t.Fatalf("ArmSecrets Account B: %v", err)
	}

	// Start request 2 (Account B) while Account A is STILL blocked in /oauth/token.
	errB := make(chan error, 1)
	go func() {
		resp, err := hc.Post("http://127.0.0.1:3128/gw/chatgpt/backend-api/codex/responses", "application/json", strings.NewReader(`{"model":"gpt-5.4","input":"req-b"}`))
		if err != nil {
			errB <- err
			return
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		errB <- nil
	}()

	// Give request 2 time to hit the per-route refresh lock before releasing A.
	time.Sleep(100 * time.Millisecond)
	close(releaseRefreshA)

	if err := <-errA; err != nil {
		t.Fatalf("request A: %v", err)
	}
	if err := <-errB; err != nil {
		t.Fatalf("request B: %v", err)
	}

	if got := maxConcurrent.Load(); got != 1 {
		t.Fatalf("concurrent OAuth refreshes across Arm = %d, want 1", got)
	}
	// Disk auth.json must NOT have been overwritten with stale Account A tokens.
	diskToks, err := ReadCodexAuthFile(authPath)
	if err != nil {
		t.Fatalf("ReadCodexAuthFile: %v", err)
	}
	if string(diskToks.AccessToken) == refreshedA {
		t.Fatalf("stale Account A refresh overwrote disk auth.json after Account B was armed")
	}

	// Subsequent request must use Account B's refreshed token, not stale Account A.
	resp3, err := hc.Post("http://127.0.0.1:3128/gw/chatgpt/backend-api/codex/responses", "application/json", strings.NewReader(`{"model":"gpt-5.4","input":"req-c"}`))
	if err != nil {
		t.Fatalf("request C: %v", err)
	}
	_, _ = io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	authMu.Lock()
	gotFinalAuth := lastChatGPTAuth
	authMu.Unlock()
	if gotFinalAuth != "Bearer "+refreshedB {
		t.Fatalf("final upstream Authorization = %q, want Bearer <refreshedB>", gotFinalAuth)
	}

	// Unit-level check: stale generation cannot overwrite a newly armed credential
	// or repopulate a closed store.
	st := NewSecretStore()
	defer st.Close()
	if err := st.Arm([]BoundCredential{{
		Route: "chatgpt", Name: "OLD", Header: "Authorization", Format: "Bearer {value}", Value: "old-tok",
		OAuth: &OAuthConfig{TokenURL: "https://auth.openai.com/oauth/token", ClientID: "c", RefreshToken: "rt-old"},
	}}); err != nil {
		t.Fatal(err)
	}
	snap, ok := st.oauthSnapshot("chatgpt")
	if !ok {
		t.Fatal("oauthSnapshot(chatgpt) = false")
	}
	if err := st.Arm([]BoundCredential{{
		Route: "chatgpt", Name: "NEW", Header: "Authorization", Format: "Bearer {value}", Value: "new-tok",
		OAuth: &OAuthConfig{TokenURL: "https://auth.openai.com/oauth/token", ClientID: "c", RefreshToken: "rt-new"},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, applied := st.applyRefreshedOAuth("chatgpt", snap.gen, OAuthTokens{AccessToken: "stale-old-tok"}); applied {
		t.Fatal("applyRefreshedOAuth unexpectedly applied stale generation over newly armed credential")
	}
	name, _, headerVal, ok := st.Lookup("chatgpt")
	if !ok || name != "NEW" || headerVal != "Bearer new-tok" {
		t.Fatalf("Lookup after stale refresh = (%q, %q, %v), want NEW / Bearer new-tok", name, headerVal, ok)
	}
}

func TestOAuthRefreshAuditsPersistenceFailureAndKeepsMemoryToken(t *testing.T) {
	expiredTok := makeTestJWT(t, map[string]any{
		"exp":                         time.Now().Add(-time.Minute).Unix(),
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct_1"},
	})
	freshTok := makeTestJWT(t, map[string]any{
		"exp":                         time.Now().Add(time.Hour).Unix(),
		"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct_2"},
	})
	const (
		ref1 = "rt_persist_fail_1"
		ref2 = "rt_persist_fail_2"
	)

	upSrv, pool := startMockModelUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "auth.openai.com" && r.URL.Path == "/oauth/token" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  freshTok,
				"refresh_token": ref2,
				"id_token":      "id_persist_2",
			})
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+freshTok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"ok","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}`)
	}, "chatgpt.com", "auth.openai.com")

	t.Run("io_error_emits_error_audit_with_hint", func(t *testing.T) {
		tmpDir := t.TempDir()
		authPath := filepath.Join(tmpDir, "auth.json")
		initialJSON := fmt.Sprintf(`{"auth_mode":"chatgpt","tokens":{"access_token":%q,"refresh_token":%q,"account_id":"acct_1"}}`, expiredTok, ref1)
		if err := os.WriteFile(authPath, []byte(initialJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		orig := writeAuthTempFile
		t.Cleanup(func() { writeAuthTempFile = orig })
		writeAuthTempFile = func(*os.Root, string, []byte, os.FileMode) error {
			return os.ErrPermission
		}

		_, rec, hc := startOAuthTestEgress(t, StartArgs{
			Session:    "devbox/persist-err",
			Agent:      "codex",
			PolicyTOML: "[sandbox]\npreset = \"locked\"\n",
			BoundSecrets: []BoundCredential{{
				Route:  "chatgpt",
				Name:   "CODEX_AUTH_JSON",
				Header: "Authorization",
				Format: "Bearer {value}",
				Value:  api.Secret(expiredTok),
				OAuth: &OAuthConfig{
					Format:        AuthFormatCodexChatGPT,
					TokenURL:      "https://auth.openai.com/oauth/token",
					ClientID:      "app_EMoamEEZ73f0CkXaXp7hrann",
					AccountHeader: "Chatgpt-Account-Id",
					AccountID:     "acct_1",
					RefreshToken:  ref1,
					ExpiresAt:     ParseJWTExpiry(expiredTok),
					AuthFile:      authPath,
				},
			}},
		}, map[string]string{
			"chatgpt.com":     upSrv.Listener.Addr().String(),
			"auth.openai.com": upSrv.Listener.Addr().String(),
		}, pool)

		resp, err := hc.Post("http://127.0.0.1:3128/gw/chatgpt/backend-api/codex/responses", "application/json", strings.NewReader(`{"model":"gpt-5.4","input":"hi"}`))
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200 (in-memory token must still work)", resp.StatusCode)
		}

		ev := rec.waitFor(t, func(e AuditEvent) bool {
			return e.Rule == "oauth_refresh"
		})
		if ev.Decision != "error" || !strings.Contains(ev.Why, "Try:") {
			t.Fatalf("oauth_refresh audit = %+v, want Decision=error with Try: hint", ev)
		}
		for _, e := range rec.snapshot() {
			if e.Rule == "oauth_refresh" && e.Decision == string(ActionAllow) {
				t.Fatalf("unexpected ActionAllow oauth_refresh audit after persistence failure: %+v", e)
			}
			raw, _ := json.Marshal(e)
			for _, sec := range []string{expiredTok, freshTok, ref1, ref2} {
				if strings.Contains(string(raw), sec) {
					t.Fatalf("secret leaked into audit: %s", raw)
				}
			}
		}
	})

	t.Run("deleted_auth_file_stays_silent_noop", func(t *testing.T) {
		tmpDir := t.TempDir()
		missingPath := filepath.Join(tmpDir, "auth.json")

		_, rec, hc := startOAuthTestEgress(t, StartArgs{
			Session:    "devbox/persist-missing",
			Agent:      "codex",
			PolicyTOML: "[sandbox]\npreset = \"locked\"\n",
			BoundSecrets: []BoundCredential{{
				Route:  "chatgpt",
				Name:   "CODEX_AUTH_JSON",
				Header: "Authorization",
				Format: "Bearer {value}",
				Value:  api.Secret(expiredTok),
				OAuth: &OAuthConfig{
					Format:        AuthFormatCodexChatGPT,
					TokenURL:      "https://auth.openai.com/oauth/token",
					ClientID:      "app_EMoamEEZ73f0CkXaXp7hrann",
					AccountHeader: "Chatgpt-Account-Id",
					AccountID:     "acct_1",
					RefreshToken:  ref1,
					ExpiresAt:     ParseJWTExpiry(expiredTok),
					AuthFile:      missingPath,
				},
			}},
		}, map[string]string{
			"chatgpt.com":     upSrv.Listener.Addr().String(),
			"auth.openai.com": upSrv.Listener.Addr().String(),
		}, pool)

		resp, err := hc.Post("http://127.0.0.1:3128/gw/chatgpt/backend-api/codex/responses", "application/json", strings.NewReader(`{"model":"gpt-5.4","input":"hi"}`))
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}

		ev := rec.waitFor(t, func(e AuditEvent) bool {
			return e.Rule == "oauth_refresh"
		})
		if ev.Decision != string(ActionAllow) {
			t.Fatalf("deleted auth file oauth_refresh audit = %+v, want ActionAllow", ev)
		}
		if _, err := os.Stat(missingPath); !os.IsNotExist(err) {
			t.Fatalf("deleted auth file was unexpectedly recreated: %v", err)
		}
	})
}

func TestOAuthExpiredHintsDeriveFromRouteAndCredentialMetadata(t *testing.T) {
	upSrv, pool := startMockModelUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "auth.acme.example" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"expired"}`)
	}, "api.acme.example", "auth.acme.example")

	eng, err := NewEngine(Config{
		Session: "devbox/acme-oauth",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Allow: []string{"auth.acme.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ap, err := NewAddressPolicyWithHosts(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub := ip4(93, 184, 216, 40)
	sd := &SafeDialer{
		Addrs: ap,
		Resolver: &countingResolver{ips: map[string][]netip.Addr{
			"api.acme.example":  {pub},
			"auth.acme.example": {pub},
		}},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upSrv.Listener.Addr().String())
		},
	}

	secrets := NewSecretStore()
	defer secrets.Close()
	gw, err := NewGateway(GatewayOptions{
		Engine:  eng,
		Dialer:  sd,
		Secrets: secrets,
		Routes: []GatewayRouteConfig{{
			Route:    "acme",
			Upstream: "https://api.acme.example",
			Guard: &agents.ModelGuard{
				Wire:  WireAnthropicMessages,
				Hosts: []string{"api.acme.example"},
				Paths: []string{"POST /v1/messages"},
			},
		}},
		TLSConfig: &tls.Config{RootCAs: pool},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	// 1. Proactive refresh failure on non-Codex route must not hardcode codex/CODEX_AUTH_JSON.
	if err := secrets.Arm([]BoundCredential{{
		Route:  "acme",
		Name:   "ACME_OAUTH_TOKEN",
		Header: "Authorization",
		Format: "Bearer {value}",
		Value:  "expired-acme-tok",
		OAuth: &OAuthConfig{
			TokenURL:     "https://auth.acme.example/oauth/token",
			ClientID:     "acme-client",
			RefreshToken: "rt_acme",
			ExpiresAt:    time.Now().Add(-time.Minute).Unix(),
		},
	}}); err != nil {
		t.Fatal(err)
	}
	req1, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:3128/gw/acme/v1/messages", strings.NewReader(`{}`))
	req1.Header.Set("Content-Type", "application/json")
	rec1 := newTestResponseRecorder()
	gw.ServeHTTP(rec1, req1)
	body1 := rec1.body.String()
	if rec1.code != http.StatusUnauthorized {
		t.Fatalf("proactive 401 status = %d body=%s", rec1.code, body1)
	}
	if strings.Contains(body1, "codex") || strings.Contains(body1, "CODEX_AUTH_JSON") || strings.Contains(body1, "ChatGPT") {
		t.Fatalf("proactive 401 hardcoded codex/ChatGPT metadata: %s", body1)
	}
	if !strings.Contains(body1, "ACME_OAUTH_TOKEN") || !strings.Contains(body1, "Try:") {
		t.Fatalf("proactive 401 missing ACME_OAUTH_TOKEN or Try: hint: %s", body1)
	}

	// 2. Reactive 401 refresh failure on non-Codex Anthropic-wire route must not hardcode
	// codex/ChatGPT/CODEX_AUTH_JSON and must share writeProviderError's Anthropic envelope.
	if err := secrets.Arm([]BoundCredential{{
		Route:  "acme",
		Name:   "ACME_OAUTH_TOKEN",
		Header: "Authorization",
		Format: "Bearer {value}",
		Value:  "unexpired-but-revoked-tok",
		OAuth: &OAuthConfig{
			TokenURL:     "https://auth.acme.example/oauth/token",
			ClientID:     "acme-client",
			RefreshToken: "rt_acme",
			ExpiresAt:    time.Now().Add(time.Hour).Unix(),
		},
	}}); err != nil {
		t.Fatal(err)
	}
	req2, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:3128/gw/acme/v1/messages", strings.NewReader(`{}`))
	req2.Header.Set("Content-Type", "application/json")
	rec2 := newTestResponseRecorder()
	gw.ServeHTTP(rec2, req2)
	body2 := rec2.body.String()
	if rec2.code != http.StatusUnauthorized {
		t.Fatalf("reactive 401 status = %d body=%s", rec2.code, body2)
	}
	if strings.Contains(body2, "codex") || strings.Contains(body2, "CODEX_AUTH_JSON") || strings.Contains(body2, "ChatGPT") {
		t.Fatalf("reactive 401 hardcoded codex/ChatGPT metadata: %s", body2)
	}
	if !strings.Contains(body2, "ACME_OAUTH_TOKEN") || !strings.Contains(body2, "Try:") {
		t.Fatalf("reactive 401 missing ACME_OAUTH_TOKEN or Try: hint: %s", body2)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(body2), &decoded); err != nil {
		t.Fatalf("reactive 401 invalid JSON: %v (%s)", err, body2)
	}
	if decoded["type"] != "error" || decoded["request_id"] == nil {
		t.Fatalf("reactive 401 Anthropic envelope missing type/request_id: %s", body2)
	}

	// 3. Built-in Codex subscription route derives its agent/secret recovery hints from the agent table (agents.All).
	var foundChatGPT bool
	for _, rc := range DefaultGatewayRoutes("codex") {
		if rc.Route == "chatgpt" {
			foundChatGPT = true
			if rc.AgentKind != "codex" || rc.SecretEnv != "CODEX_AUTH_JSON" {
				t.Fatalf("DefaultGatewayRoutes(codex) chatgpt = %+v, want AgentKind=codex SecretEnv=CODEX_AUTH_JSON", rc)
			}
		}
	}
	if !foundChatGPT {
		t.Fatal("DefaultGatewayRoutes(codex) missing chatgpt route")
	}
}

func TestRefreshOAuthRouteHonoursCancelWhileWaitingForGate(t *testing.T) {
	eng, err := NewEngine(Config{Session: "s/oauth-gate", Agent: "codex"})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	st := NewSecretStore()
	t.Cleanup(st.Close)
	if err := st.Arm([]BoundCredential{{
		Route:  "chatgpt",
		Name:   "CODEX_AUTH_JSON",
		Header: "Authorization",
		Format: "Bearer {value}",
		Value:  api.Secret("old-tok"),
		OAuth: &OAuthConfig{
			Format:       AuthFormatCodexChatGPT,
			TokenURL:     "https://auth.openai.com/oauth/token",
			ClientID:     "client-1",
			RefreshToken: api.Secret("rt-1"),
		},
	}}); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	gw, err := NewGateway(GatewayOptions{
		Engine:  eng,
		Dialer:  NewSafeDialer(nil, eng),
		Secrets: st,
		Routes:  DefaultGatewayRoutes("codex"),
	})
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	t.Cleanup(gw.Close)
	route := gw.routes["chatgpt"]

	// Hold the per-route refresh gate to simulate an in-flight refresh.
	release, armed, err := st.acquireRefreshGate(context.Background(), "chatgpt")
	if err != nil || !armed {
		t.Fatalf("acquireRefreshGate: armed=%v err=%v", armed, err)
	}
	defer release()

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := gw.refreshOAuthRoute(canceledCtx, route, "old-tok", "unauthorized"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx err = %v, want context.Canceled", err)
	}

	deadlineCtx, cancelDL := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancelDL()
	start := time.Now()
	if _, err := gw.refreshOAuthRoute(deadlineCtx, route, "old-tok", "unauthorized"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline ctx err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("refreshOAuthRoute blocked %v past 40ms deadline", elapsed)
	}
}
