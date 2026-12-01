package egress

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestDenyHintsPOSIXShellQuoting(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "devbox/my $(id) 's'",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Path containing command substitution, backticks and single quotes must be
	// POSIX single-quoted (never Go double-quoted) and --in must quote session.
	hint := eng.denyMethodHint("api.github.com", 443, "POST", "/repos/a/$(whoami)/`id`/o'b", "blocked")
	wantGrant := `'POST api.github.com/repos/a/$(whoami)/` + "`id`" + `/o'\''b'`
	wantSess := `'devbox/my $(id) '\''s'\'''`
	if !strings.Contains(hint, brand.Name+" policy allow "+wantGrant+" --in "+wantSess) {
		t.Fatalf("denyMethodHint = %q, want POSIX single-quoted command containing %q and %q", hint, wantGrant, wantSess)
	}
	if strings.Contains(hint, `"POST `) {
		t.Fatalf("denyMethodHint used Go double quotes instead of POSIX single quotes: %q", hint)
	}

	// Class hint uses POSIX single quotes for wildcard argument and session.
	classHint := eng.denyClassHint("registry.npmjs.org", 443, "POST", "/pkg", "registry")
	wantClass := `'POST registry.npmjs.org/*'`
	if !strings.Contains(classHint, brand.Name+" policy allow "+wantClass+" --in "+wantSess) {
		t.Fatalf("denyClassHint = %q, want %q and %q", classHint, wantClass, wantSess)
	}

	// DenyHint quotes unsafe session and IPv6 host:port targets.
	denyHint := eng.DenyHint("2001:db8::1", 8443)
	if !strings.Contains(denyHint, brand.Name+" policy allow '[2001:db8::1]:8443' --in "+wantSess) {
		t.Fatalf("DenyHint(ipv6) = %q, want single-quoted target and session", denyHint)
	}

	// Push door hint quotes repo path with shell metacharacters and session.
	sdec := eng.CheckServiceRequest("github.com", 443, "POST", "/acme/$(id)/git-receive-pack", nil)
	if sdec.Allowed {
		t.Fatalf("expected ungranted push to be refused")
	}
	if !strings.Contains(sdec.Why, brand.Name+" policy allow push 'github.com/acme/$(id)' --in "+wantSess) {
		t.Fatalf("push hint = %q, want POSIX single-quoted repo and session", sdec.Why)
	}

	// Plain safe tokens stay unquoted for readability.
	plainEng, err := NewEngine(Config{Session: "box/s1", Sandbox: SandboxConfig{Preset: PresetLocked}})
	if err != nil {
		t.Fatalf("NewEngine plain: %v", err)
	}
	plainHint := plainEng.DenyHint("example.com", 443)
	if want := brand.Name + " policy allow example.com --in box/s1"; !strings.Contains(plainHint, want) {
		t.Fatalf("plain DenyHint = %q, want %q", plainHint, want)
	}
}

func TestScopedOnceGrantPreservesMethodAndPathScope(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "box/scoped-once",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownDeny},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if err := eng.AllowOnce("GET example.org/read", 1); err != nil {
		t.Fatalf("AllowOnce: %v", err)
	}

	if intercept, _ := eng.ShouldIntercept("example.org", 443); !intercept {
		t.Fatalf("ShouldIntercept(example.org, 443) = false, want true while scoped --once is active")
	}
	if !eng.HasPathRule("example.org", 443) {
		t.Fatalf("HasPathRule(example.org, 443) = false, want true while path-scoped --once is active")
	}

	// CONNECT must open in ModeIntercept without consuming the scoped --once grant.
	connDec := eng.DecideForFlow(Request{Host: "example.org", Port: 443, Method: http.MethodConnect})
	if connDec.Action != ActionAllow || connDec.Mode != ModeIntercept {
		t.Fatalf("DecideForFlow(CONNECT) = %+v, want allow ModeIntercept", connDec)
	}

	// Wrong method or wrong path must be denied without consuming the grant.
	for _, bad := range []Request{
		{Host: "example.org", Port: 443, Method: http.MethodPost, Path: "/read"},
		{Host: "example.org", Port: 443, Method: http.MethodGet, Path: "/other"},
	} {
		if d := eng.DecideHTTPForFlow(bad); d.Action != ActionDeny || d.Rule != "method_path" {
			t.Fatalf("DecideHTTPForFlow(%s %s) = %+v, want deny method_path", bad.Method, bad.Path, d)
		}
	}

	// Matching HTTP request consumes the single use atomically across concurrent callers.
	var allowed atomic.Int64
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			d := eng.DecideHTTPForFlow(Request{Host: "example.org", Port: 443, Method: http.MethodGet, Path: "/read"})
			if d.Action == ActionAllow {
				allowed.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := allowed.Load(); got != 1 {
		t.Fatalf("concurrent matching scoped --once requests allowed = %d, want 1", got)
	}

	// After consumption, both HTTP and CONNECT are refused and intercept/path flags clear.
	if d := eng.DecideHTTPForFlow(Request{Host: "example.org", Port: 443, Method: http.MethodGet, Path: "/read"}); d.Action != ActionDeny {
		t.Fatalf("second DecideHTTPForFlow after consume = %+v, want deny", d)
	}
	if d := eng.DecideForFlow(Request{Host: "example.org", Port: 443, Method: http.MethodConnect}); d.Action != ActionDeny {
		t.Fatalf("DecideForFlow(CONNECT) after consume = %+v, want deny", d)
	}
	if intercept, _ := eng.ShouldIntercept("example.org", 443); intercept {
		t.Fatalf("ShouldIntercept remained true after scoped --once was consumed")
	}
	if eng.HasPathRule("example.org", 443) {
		t.Fatalf("HasPathRule remained true after scoped --once was consumed")
	}
}

func TestScopedOnceEndToEndInterceptTLS(t *testing.T) {
	for _, unknown := range []UnknownAction{UnknownDeny, UnknownAsk} {
		t.Run("unknown_"+string(unknown), func(t *testing.T) {
			h := newInterceptHarness(t, Config{
				Session:   "devbox/once-e2e",
				SessionID: "onc23456",
				Sandbox:   SandboxConfig{Preset: PresetLocked},
				Network:   NetworkConfig{Unknown: unknown},
			}, true)
			if err := h.engine.AllowOnce("GET once-scoped.example/read", 1); err != nil {
				t.Fatalf("AllowOnce: %v", err)
			}
			client := h.client(t, false)

			// Wrong method and wrong path must return 403 and preserve the --once grant.
			reqPost, _ := http.NewRequest(http.MethodPost, "https://once-scoped.example/read", strings.NewReader("x"))
			respPost, err := client.Do(reqPost)
			if err != nil {
				t.Fatalf("POST /read: %v", err)
			}
			_, _ = io.Copy(io.Discard, respPost.Body)
			_ = respPost.Body.Close()
			if respPost.StatusCode != http.StatusForbidden {
				t.Fatalf("POST /read = %d, want 403", respPost.StatusCode)
			}

			respOther, err := client.Get("https://once-scoped.example/other")
			if err != nil {
				t.Fatalf("GET /other: %v", err)
			}
			_, _ = io.Copy(io.Discard, respOther.Body)
			_ = respOther.Body.Close()
			if respOther.StatusCode != http.StatusForbidden {
				t.Fatalf("GET /other = %d, want 403", respOther.StatusCode)
			}
			if h.upstreamHits.Load() != 0 {
				t.Fatalf("non-matching requests reached upstream: hits=%d", h.upstreamHits.Load())
			}

			// Matching GET /read succeeds once.
			respOK, err := client.Get("https://once-scoped.example/read")
			if err != nil {
				t.Fatalf("GET /read: %v", err)
			}
			_, _ = io.Copy(io.Discard, respOK.Body)
			_ = respOK.Body.Close()
			if respOK.StatusCode != http.StatusOK {
				t.Fatalf("GET /read = %d, want 200", respOK.StatusCode)
			}
			if h.upstreamHits.Load() != 1 {
				t.Fatalf("upstreamHits = %d, want 1", h.upstreamHits.Load())
			}

			// A second GET /read over the same keep-alive TLS tunnel must be refused.
			respSecond, err := client.Get("https://once-scoped.example/read")
			if err != nil {
				t.Fatalf("second GET /read: %v", err)
			}
			_, _ = io.Copy(io.Discard, respSecond.Body)
			_ = respSecond.Body.Close()
			if respSecond.StatusCode != http.StatusForbidden {
				t.Fatalf("second GET /read = %d, want 403", respSecond.StatusCode)
			}
			if h.upstreamHits.Load() != 1 {
				t.Fatalf("second GET /read reached upstream: hits=%d", h.upstreamHits.Load())
			}
		})
	}

	// Scoped --once also lifts a static service deny exactly once.
	h := newInterceptHarness(t, Config{
		Session:   "devbox/once-svc",
		SessionID: "svc23456",
		Sandbox:   SandboxConfig{Preset: PresetBalanced},
	}, true)
	if err := h.engine.AllowOnce("POST api.github.com/user/repos", 1); err != nil {
		t.Fatalf("AllowOnce github: %v", err)
	}
	client := h.client(t, false)
	req1, _ := http.NewRequest(http.MethodPost, "https://api.github.com/user/repos", strings.NewReader(`{"name":"a"}`))
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("first POST /user/repos: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("first POST /user/repos = %d, want 200", resp1.StatusCode)
	}
	req2, _ := http.NewRequest(http.MethodPost, "https://api.github.com/user/repos", strings.NewReader(`{"name":"b"}`))
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("second POST /user/repos: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("second POST /user/repos = %d, want 403", resp2.StatusCode)
	}
}

func TestUnscopedOnceRespectsClassAndServiceRules(t *testing.T) {
	t.Run("plain_http_decide", func(t *testing.T) {
		for _, unknown := range []UnknownAction{UnknownDeny, UnknownAsk} {
			t.Run("unknown_"+string(unknown), func(t *testing.T) {
				cases := []struct {
					host       string
					denyMethod string
					denyPath   string
					wantRule   string
					okPath     string
				}{
					{"s3.amazonaws.com", http.MethodPut, "/bucket/exfil", "class:object_store", "/bucket/file"},
					{"rubygems.org", http.MethodPost, "/api/v1/gems", "class:registry", "/specs.4.8.gz"},
					{"api.github.com", http.MethodPost, "/user/repos", "service:github", "/repos/acme/app"},
				}
				for _, tc := range cases {
					eng, err := NewEngine(Config{
						Session: "devbox/unscoped-once",
						Sandbox: SandboxConfig{Preset: PresetLocked},
						Network: NetworkConfig{Unknown: unknown},
					})
					if err != nil {
						t.Fatalf("NewEngine: %v", err)
					}
					target := tc.host + ":80"
					if err := eng.AllowOnce(target, 1); err != nil {
						t.Fatalf("AllowOnce(%s): %v", target, err)
					}

					// Forbidden write must be refused by class/service rule without consuming --once.
					if d := eng.DecideHTTPForFlow(Request{Host: tc.host, Port: 80, Method: tc.denyMethod, Path: tc.denyPath}); d.Action != ActionDeny || d.Rule != tc.wantRule {
						t.Fatalf("%s %s%s = %+v, want deny %s", tc.denyMethod, tc.host, tc.denyPath, d, tc.wantRule)
					}
					// Safe GET must still succeed once using the preserved --once grant.
					if d := eng.DecideHTTPForFlow(Request{Host: tc.host, Port: 80, Method: http.MethodGet, Path: tc.okPath}); d.Action != ActionAllow || d.Rule != "once:"+target {
						t.Fatalf("GET %s%s = %+v, want allow once:%s", tc.host, tc.okPath, d, target)
					}
					// Second GET must be refused once consumed.
					if d := eng.DecideHTTPForFlow(Request{Host: tc.host, Port: 80, Method: http.MethodGet, Path: tc.okPath}); d.Action != ActionDeny {
						t.Fatalf("second GET %s%s = %+v, want deny", tc.host, tc.okPath, d)
					}
				}
			})
		}
	})

	t.Run("intercept_tls", func(t *testing.T) {
		cases := []struct {
			host       string
			denyMethod string
			denyPath   string
			wantRule   string
			okPath     string
		}{
			{"s3.amazonaws.com", http.MethodPut, "/bucket/exfil", "class:object_store", "/bucket/file"},
			{"rubygems.org", http.MethodPost, "/api/v1/gems", "class:registry", "/specs.4.8.gz"},
			{"api.github.com", http.MethodPost, "/user/repos", "service:github", "/repos/acme/app"},
		}
		for _, unknown := range []UnknownAction{UnknownDeny, UnknownAsk} {
			for _, tc := range cases {
				t.Run(string(unknown)+"_"+tc.host, func(t *testing.T) {
					h := newInterceptHarness(t, Config{
						Session:   "devbox/unscoped-tls",
						SessionID: "unt23456",
						Sandbox:   SandboxConfig{Preset: PresetLocked},
						Network:   NetworkConfig{Unknown: unknown},
					}, true)
					if err := h.engine.AllowOnce(tc.host, 1); err != nil {
						t.Fatalf("AllowOnce(%s): %v", tc.host, err)
					}
					client := h.client(t, false)

					reqDeny, _ := http.NewRequest(tc.denyMethod, "https://"+tc.host+tc.denyPath, strings.NewReader("payload"))
					respDeny, err := client.Do(reqDeny)
					if err != nil {
						t.Fatalf("%s https://%s%s: %v", tc.denyMethod, tc.host, tc.denyPath, err)
					}
					_, _ = io.Copy(io.Discard, respDeny.Body)
					_ = respDeny.Body.Close()
					if respDeny.StatusCode != http.StatusForbidden {
						t.Fatalf("%s https://%s%s = %d, want 403", tc.denyMethod, tc.host, tc.denyPath, respDeny.StatusCode)
					}
					if h.upstreamHits.Load() != 0 {
						t.Fatalf("forbidden %s reached upstream: hits=%d", tc.denyMethod, h.upstreamHits.Load())
					}
					waitForAuditEvent(t, h, tc.wantRule, func(ev AuditEvent) bool {
						return ev.Host == tc.host && ev.Decision == string(ActionDeny) && ev.Rule == tc.wantRule
					})

					// GET on the same intercepted tunnel still succeeds.
					respOK, err := client.Get("https://" + tc.host + tc.okPath)
					if err != nil {
						t.Fatalf("GET https://%s%s: %v", tc.host, tc.okPath, err)
					}
					_, _ = io.Copy(io.Discard, respOK.Body)
					_ = respOK.Body.Close()
					if respOK.StatusCode != http.StatusOK {
						t.Fatalf("GET https://%s%s = %d, want 200", tc.host, tc.okPath, respOK.StatusCode)
					}
					if h.upstreamHits.Load() != 1 {
						t.Fatalf("upstreamHits = %d, want 1", h.upstreamHits.Load())
					}
				})
			}
		}
	})

	t.Run("scoped_once_lifts_class_write_once", func(t *testing.T) {
		h := newInterceptHarness(t, Config{
			Session:   "devbox/scoped-s3",
			SessionID: "scs23456",
			Sandbox:   SandboxConfig{Preset: PresetLocked},
			Network:   NetworkConfig{Unknown: UnknownDeny},
		}, true)
		if err := h.engine.AllowOnce("PUT s3.amazonaws.com/bucket/*", 1); err != nil {
			t.Fatalf("AllowOnce: %v", err)
		}
		client := h.client(t, false)

		req1, _ := http.NewRequest(http.MethodPut, "https://s3.amazonaws.com/bucket/a.bin", strings.NewReader("ok"))
		resp1, err := client.Do(req1)
		if err != nil {
			t.Fatalf("first PUT: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp1.Body)
		_ = resp1.Body.Close()
		if resp1.StatusCode != http.StatusOK {
			t.Fatalf("first PUT = %d, want 200", resp1.StatusCode)
		}

		req2, _ := http.NewRequest(http.MethodPut, "https://s3.amazonaws.com/bucket/b.bin", strings.NewReader("nope"))
		resp2, err := client.Do(req2)
		if err != nil {
			t.Fatalf("second PUT: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp2.Body)
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("second PUT = %d, want 403", resp2.StatusCode)
		}
		if h.upstreamHits.Load() != 1 {
			t.Fatalf("upstreamHits = %d, want 1", h.upstreamHits.Load())
		}
	})
}

func TestScopedOnceLiftsBodyInspectedGitHubDenies(t *testing.T) {
	h := newInterceptHarness(t, Config{
		Session:   "devbox/once-gh-body",
		SessionID: "ghb23456",
		Sandbox:   SandboxConfig{Preset: PresetBalanced},
	}, true)
	if err := h.engine.AllowOnce("POST api.github.com/graphql", 1); err != nil {
		t.Fatalf("AllowOnce graphql: %v", err)
	}
	if err := h.engine.AllowOnce("PUT api.github.com/repos/o/r/contents/.github/workflows/*", 1); err != nil {
		t.Fatalf("AllowOnce workflows: %v", err)
	}
	if err := h.engine.AllowOnce("POST github.com/acme/app.git/git-receive-pack", 1); err != nil {
		t.Fatalf("AllowOnce receive-pack: %v", err)
	}
	client := h.client(t, false)

	// Safe read-only GraphQL query succeeds without burning the --once grant.
	safeBody := `{"query":"query { viewer { login } }"}`
	reqSafe, _ := http.NewRequest(http.MethodPost, "https://api.github.com/graphql", strings.NewReader(safeBody))
	reqSafe.Header.Set("Content-Type", "application/json")
	respSafe, err := client.Do(reqSafe)
	if err != nil {
		t.Fatalf("safe GraphQL: %v", err)
	}
	_, _ = io.Copy(io.Discard, respSafe.Body)
	_ = respSafe.Body.Close()
	if respSafe.StatusCode != http.StatusOK {
		t.Fatalf("safe GraphQL = %d, want 200", respSafe.StatusCode)
	}

	// First forbidden GraphQL mutation consumes the --once grant and succeeds.
	mutBody := `{"query":"mutation { deleteRef(input:{refId:\"x\"}) { clientMutationId } }"}`
	reqMut1, _ := http.NewRequest(http.MethodPost, "https://api.github.com/graphql", strings.NewReader(mutBody))
	reqMut1.Header.Set("Content-Type", "application/json")
	respMut1, err := client.Do(reqMut1)
	if err != nil {
		t.Fatalf("first GraphQL mutation: %v", err)
	}
	_, _ = io.Copy(io.Discard, respMut1.Body)
	_ = respMut1.Body.Close()
	if respMut1.StatusCode != http.StatusOK {
		t.Fatalf("first GraphQL mutation = %d, want 200", respMut1.StatusCode)
	}
	waitForAuditEvent(t, h, "once:POST api.github.com/graphql", func(ev AuditEvent) bool {
		return ev.Host == "api.github.com" && ev.Path == "/graphql" && ev.Decision == string(ActionAllow) && ev.Rule == "once:POST api.github.com/graphql"
	})

	// Second forbidden GraphQL mutation is refused after the --once grant is spent.
	reqMut2, _ := http.NewRequest(http.MethodPost, "https://api.github.com/graphql", strings.NewReader(mutBody))
	reqMut2.Header.Set("Content-Type", "application/json")
	respMut2, err := client.Do(reqMut2)
	if err != nil {
		t.Fatalf("second GraphQL mutation: %v", err)
	}
	_, _ = io.Copy(io.Discard, respMut2.Body)
	_ = respMut2.Body.Close()
	if respMut2.StatusCode != http.StatusForbidden {
		t.Fatalf("second GraphQL mutation = %d, want 403", respMut2.StatusCode)
	}

	// Body-inspected workflow write lifts once and denies on the second attempt.
	wfBody := `{"branch":"main","message":"ci","content":"eA=="}`
	reqWF1, _ := http.NewRequest(http.MethodPut, "https://api.github.com/repos/o/r/contents/.github/workflows/ci.yml", strings.NewReader(wfBody))
	reqWF1.Header.Set("Content-Type", "application/json")
	respWF1, err := client.Do(reqWF1)
	if err != nil {
		t.Fatalf("first workflow PUT: %v", err)
	}
	_, _ = io.Copy(io.Discard, respWF1.Body)
	_ = respWF1.Body.Close()
	if respWF1.StatusCode != http.StatusOK {
		t.Fatalf("first workflow PUT = %d, want 200", respWF1.StatusCode)
	}
	reqWF2, _ := http.NewRequest(http.MethodPut, "https://api.github.com/repos/o/r/contents/.github/workflows/ci.yml", strings.NewReader(wfBody))
	reqWF2.Header.Set("Content-Type", "application/json")
	respWF2, err := client.Do(reqWF2)
	if err != nil {
		t.Fatalf("second workflow PUT: %v", err)
	}
	_, _ = io.Copy(io.Discard, respWF2.Body)
	_ = respWF2.Body.Close()
	if respWF2.StatusCode != http.StatusForbidden {
		t.Fatalf("second workflow PUT = %d, want 403", respWF2.StatusCode)
	}

	// git-receive-pack push door must never be bypassed by a scoped --once grant.
	reqPush, _ := http.NewRequest(http.MethodPost, "https://github.com/acme/app.git/git-receive-pack", strings.NewReader("0000"))
	respPush, err := client.Do(reqPush)
	if err != nil {
		t.Fatalf("POST git-receive-pack: %v", err)
	}
	_, _ = io.Copy(io.Discard, respPush.Body)
	_ = respPush.Body.Close()
	if respPush.StatusCode != http.StatusForbidden {
		t.Fatalf("POST git-receive-pack = %d, want 403 (push_door must hold)", respPush.StatusCode)
	}
}

func waitForAuditEvent(t *testing.T, h *interceptHarness, desc string, match func(AuditEvent) bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		for _, ev := range h.events() {
			if match(ev) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for audit event %q, got %+v", desc, h.events())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestHasPathRuleIgnoresExpiredGrants(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "box/path-expiry",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	eng.nowFunc = func() time.Time { return now }
	deadline := now.Add(10 * time.Minute)

	if eng.HasPathRule("registry.npmjs.org", 443) {
		t.Fatalf("HasPathRule before timed grant = true, want false")
	}
	if err := eng.AllowFor("POST registry.npmjs.org/special/*", deadline); err != nil {
		t.Fatalf("AllowFor: %v", err)
	}
	if !eng.HasPathRule("registry.npmjs.org", 443) {
		t.Fatalf("HasPathRule before expiry = false, want true")
	}
	now = deadline
	if eng.HasPathRule("registry.npmjs.org", 443) {
		t.Fatalf("HasPathRule at/after expiry = true, want false")
	}
}

func TestReloadDeduplicatesLocks(t *testing.T) {
	cfg := Config{
		Session: "box/reload-locks",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Lock: LockConfig{
			Deny: []string{"evil.example.com", "198.51.100.0/24"},
		},
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if got := len(eng.snap.Load().locks); got != 2 {
		t.Fatalf("initial locks = %d, want 2", got)
	}

	// Reload 20 times with the same and differently cased locks -> count must stay 2.
	for range 20 {
		reloadCfg := cfg
		reloadCfg.Lock.Deny = []string{"EVIL.example.com", "198.51.100.0/24"}
		if err := eng.Reload(reloadCfg); err != nil {
			t.Fatalf("Reload: %v", err)
		}
	}
	if got := len(eng.snap.Load().locks); got != 2 {
		t.Fatalf("locks after 20 reloads = %d, want 2 (deduplicated)", got)
	}

	// Removing a lock from config preserves the prior lock, and adding a new one increases count to 3.
	if err := eng.Reload(Config{
		Session: "box/reload-locks",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Lock:    LockConfig{Deny: []string{"newlock.example.com"}},
	}); err != nil {
		t.Fatalf("Reload with new lock: %v", err)
	}
	if got := len(eng.snap.Load().locks); got != 3 {
		t.Fatalf("locks after adding new lock = %d, want 3", got)
	}
	if dec := eng.Decide(Request{Host: "evil.example.com", Port: 443}); dec.Action != ActionDeny {
		t.Fatalf("prior lock lost after Reload: %+v", dec)
	}
	if dec := eng.Decide(Request{Host: "newlock.example.com", Port: 443}); dec.Action != ActionDeny {
		t.Fatalf("new lock missing after Reload: %+v", dec)
	}
}

func TestCheckLiteralIPRangeFailsClosedWhenAddressPolicyNil(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "169.254.169.254", "198.51.100.1", "::1"} {
		why, refused := checkLiteralIPRange(nil, ip, true, nil)
		if !refused || why == "" {
			t.Fatalf("checkLiteralIPRange(nil, %q) = (%q, %v), want fail-closed refusal", ip, why, refused)
		}
	}
	if why, refused := checkLiteralIPRange(nil, "example.com", true, nil); refused || why != "" {
		t.Fatalf("checkLiteralIPRange(nil, hostname) = (%q, %v), want non-IP pass-through", why, refused)
	}
}
