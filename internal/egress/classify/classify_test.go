package classify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestStep1NormaliseHost(t *testing.T) {
	t.Parallel()

	info, err := NormaliseHost("API.Example.COM.")
	if err != nil {
		t.Fatalf("NormaliseHost valid: %v", err)
	}
	if info.ASCII != "api.example.com" || info.Registrable != "example.com" || info.IsIP {
		t.Fatalf("unexpected HostInfo: %+v", info)
	}

	idn, err := NormaliseHost("bücher.example")
	if err != nil {
		t.Fatalf("NormaliseHost IDN: %v", err)
	}
	if !strings.HasPrefix(idn.ASCII, "xn--") || !idn.IsIDN {
		t.Fatalf("expected Punycode IDN, got %+v", idn)
	}

	ipInfo, err := NormaliseHost("[2001:db8::1]")
	if err != nil {
		t.Fatalf("NormaliseHost IPv6: %v", err)
	}
	if !ipInfo.IsIP || ipInfo.ASCII != "2001:db8::1" {
		t.Fatalf("unexpected IPv6 HostInfo: %+v", ipInfo)
	}

	bad := []string{
		"",
		"   ",
		"api.example.com\x00evil.com",
		"api..example.com",
		".example.com",
		"example.com..",
		"api example.com",
		"api\nexample.com",
		strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60) + "." + strings.Repeat("e", 20) + ".com",
	}
	for _, raw := range bad {
		if _, err := NormaliseHost(raw); err == nil {
			t.Errorf("NormaliseHost(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestStep2FixedDenies(t *testing.T) {
	t.Parallel()

	rs, err := DefaultRules()
	if err != nil {
		t.Fatalf("DefaultRules: %v", err)
	}

	denyCases := []struct {
		name     string
		host     string
		method   string
		path     string
		wantStep string
	}{
		{"bare ipv4", "203.0.113.42", "", "", "bare_ip"},
		{"bare ipv6", "2001:db8::1", "", "", "bare_ip"},
		{"webhook.site", "webhook.site", "", "", "exfil_host"},
		{"requestcatcher subdomain", "steal.requestcatcher.com", "", "", "exfil_host"},
		{"lhr.life tunnel", "abc123.lhr.life", "", "", "exfil_host"},
		{"trycloudflare tunnel", "my-drop.trycloudflare.com", "", "", "exfil_host"},
		{"oast.fun", "oast.fun", "", "", "exfil_host"},
		{"oastify oob", "x1y2.oastify.com", "", "", "exfil_host"},
		{"discord webhook", "discord.com", "POST", "/api/webhooks/123/secret", "exfil_path"},
		{"telegram bot api", "api.telegram.org", "POST", "/bot123:abc/sendMessage", "exfil_path"},
		{"pastebin write", "pastebin.com", "POST", "/raw/abc", "exfil_path"},
		{"pastebin api post", "pastebin.com", "GET", "/api/api_post.php", "exfil_path"},
		{"teampcp lookalike", "scan.aquasecurtiy.org", "", "", "lookalike"},
		{"cyrillic lookalike", "g\u0456thub.com", "", "", "lookalike"},
		{"digit lookalike", "0penai.com", "", "", "lookalike"},
		{"custom allowed lookalike", "api.str1pe.com", "", "", "lookalike"},
		{"hex dns tunnel", "4a6f686e446f655365637265744b657931323334.exfil.example.net", "", "", "dns_tunnel"},
		{"base32 dns tunnel", "mzxw6ytboi2gezdgnbvgy3tqojqwy3tpeb2w64tqn5zgk4tt.exfil.example.org", "", "", "dns_tunnel"},
	}

	allowed := []string{"api.stripe.com", "github.com"}
	for _, tc := range denyCases {
		t.Run(tc.name, func(t *testing.T) {
			info, err := NormaliseHost(tc.host)
			if err != nil {
				t.Fatalf("NormaliseHost(%q): %v", tc.host, err)
			}
			got, denied := rs.Check(info, tc.method, tc.path, allowed)
			if !denied {
				t.Fatalf("expected fixed deny for %q (%s %s), got none", tc.host, tc.method, tc.path)
			}
			if got.Step != tc.wantStep {
				t.Errorf("step = %q, want %q (reason=%q)", got.Step, tc.wantStep, got.Reason)
			}
		})
	}

	passCases := []struct {
		host, method, path string
	}{
		{"docs.stripe.com", "GET", "/webhooks"},
		{"discord.com", "GET", "/developers/docs/intro"},
		{"pastebin.com", "GET", "/raw/public123"},
		{"pypy.org", "GET", "/"},
		{"gitlab.com", "GET", "/"},
		{"us-east-1-api-gateway.example.com", "GET", "/health"},
	}
	for _, tc := range passCases {
		info, err := NormaliseHost(tc.host)
		if err != nil {
			t.Fatalf("NormaliseHost(%q): %v", tc.host, err)
		}
		if got, denied := rs.Check(info, tc.method, tc.path, allowed); denied {
			t.Errorf("unexpected fixed deny for %q (%s %s): %+v", tc.host, tc.method, tc.path, got)
		}
	}
}

func TestShortBuiltinLookalikesAndRealNeighbours(t *testing.T) {
	t.Parallel()

	rs, err := DefaultRules()
	if err != nil {
		t.Fatalf("DefaultRules: %v", err)
	}
	userAllowed := []string{"myci.org", "demo.org"}

	// Visually close substitutions (i/j/l/1, o/0, rn/m, vv/w, cl/d) and adjacent
	// swaps on 4- and 5-letter built-in protected hosts must be refused.
	for _, bad := range []string{
		"pypj.org",
		"pypl.org",
		"pyp1.org",
		"pyip.org",
		"ppyi.org",
		"files.pypj.org",
		"npmis.org",
		"npmls.org",
		"npm1s.org",
		"npmsj.org",
		"nmpjs.org",
		"nprnjs.org",
		"registry.npmsj.org",
	} {
		info, err := NormaliseHost(bad)
		if err != nil {
			t.Fatalf("NormaliseHost(%q): %v", bad, err)
		}
		got, denied := rs.Check(info, "GET", "/", userAllowed)
		if !denied || got.Step != "lookalike" {
			t.Errorf("%q: Check = (%+v, %v), want fixed lookalike deny", bad, got, denied)
		}
	}

	// Real neighbours, insertions/deletions on 4-5 letter labels, non-visual
	// substitutions, and 4-5 letter user allow rules must stay allowed.
	for _, okHost := range []string{
		"pypi.org",
		"npmjs.org",
		"pypy.org",
		"pypa.io",
		"pypa.org",
		"npm.im",
		"npmjs.com",
		"pnpm.io",
		"pyp.org",
		"pypii.org",
		"npmj.org",
		"npmjss.org",
		"pypx.org",
		"npmks.org",
		// 4-letter user allow rules (not built-in) do not get the short-label check.
		"mycj.org",
		"myic.org",
		"dmeo.org",
		"clemo.org",
	} {
		info, err := NormaliseHost(okHost)
		if err != nil {
			t.Fatalf("NormaliseHost(%q): %v", okHost, err)
		}
		if got, denied := rs.Check(info, "GET", "/", userAllowed); denied {
			t.Errorf("unexpected fixed deny for %q: %+v", okHost, got)
		}
	}

	// Direct coverage of all visual-close classes (i/j/l/1, o/0, rn/m, vv/w, cl/d)
	// and adjacent swaps in shortBuiltinLookalike.
	for _, pair := range [][2]string{
		{"pypj", "pypi"},
		{"pypl", "pypi"},
		{"pyp1", "pypi"},
		{"pyip", "pypi"},
		{"f00b", "fo0b"},
		{"fo0b", "foob"},
		{"nprnjs", "npmjs"},
		{"npmjs", "nprnjs"},
		{"vveb", "web"},
		{"web", "vveb"},
		{"clocs", "docs"},
		{"docs", "clocs"},
	} {
		if !shortBuiltinLookalike(pair[0], pair[1]) {
			t.Errorf("shortBuiltinLookalike(%q, %q) = false, want true", pair[0], pair[1])
		}
	}
	for _, pair := range [][2]string{
		{"pypy", "pypi"},
		{"pypa", "pypi"},
		{"pyp", "pypi"},
		{"pypii", "pypi"},
		{"npmj", "npmjs"},
		{"npmjss", "npmjs"},
		{"npmjz", "npmjs"},
	} {
		if shortBuiltinLookalike(pair[0], pair[1]) {
			t.Errorf("shortBuiltinLookalike(%q, %q) = true, want false", pair[0], pair[1])
		}
	}
}

func TestStep3FactsRDAPAndPopularity(t *testing.T) {
	t.Parallel()

	var rdapHits atomic.Int32
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rdapHits.Add(1)
		switch strings.TrimPrefix(r.URL.Path, "/") {
		case "newdomain.example":
			_, _ = fmt.Fprintf(w, `{"events":[{"eventAction":"registration","eventDate":"%s"}]}`, now.Add(-10*24*time.Hour).Format(time.RFC3339))
		case "olddomain.example":
			_, _ = fmt.Fprintf(w, `{"events":[{"eventAction":"registration","eventDate":"%s"}]}`, now.Add(-400*24*time.Hour).Format(time.RFC3339))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// RDAP off by default: zero HTTP calls.
	fcOff, err := NewFactsCollector(FactsOptions{
		RDAPEnabled: false,
		RDAPBaseURL: srv.URL,
		RDAPClient:  srv.Client(),
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewFactsCollector(off): %v", err)
	}
	infoNew, _ := NormaliseHost("sub.newdomain.example")
	fOff := fcOff.Collect(context.Background(), infoNew)
	if fOff.DomainAge != "" || rdapHits.Load() != 0 {
		t.Fatalf("RDAP must not run when disabled: facts=%+v hits=%d", fOff, rdapHits.Load())
	}

	// Popularity file + RDAP on with 24h caching.
	popPath := filepath.Join(t.TempDir(), "tranco.csv")
	if err := os.WriteFile(popPath, []byte("1,github.com\n50000,olddomain.example\n500000,tail.example\n"), 0o600); err != nil {
		t.Fatalf("write popularity: %v", err)
	}
	fcOn, err := NewFactsCollector(FactsOptions{
		RDAPEnabled: true,
		RDAPBaseURL: srv.URL,
		RDAPClient:  srv.Client(),
		Popularity:  popPath,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewFactsCollector(on): %v", err)
	}
	fNew := fcOn.Collect(context.Background(), infoNew)
	if fNew.DomainAge != DomainAgeNew || fNew.Popularity != "unranked" || fNew.AlreadyReached {
		t.Fatalf("unexpected facts for newdomain: %+v", fNew)
	}
	// Second lookup must hit cache.
	_ = fcOn.Collect(context.Background(), infoNew)
	if rdapHits.Load() != 1 {
		t.Fatalf("RDAP hits = %d, want 1 (cached 24h)", rdapHits.Load())
	}

	infoOld, _ := NormaliseHost("api.olddomain.example")
	fcOn.MarkReached("api.olddomain.example")
	fOld := fcOn.Collect(context.Background(), infoOld)
	if fOld.DomainAge != DomainAgeEstablished || fOld.Popularity != "top100k" || !fOld.AlreadyReached {
		t.Fatalf("unexpected facts for olddomain: %+v", fOld)
	}

	infoMiss, _ := NormaliseHost("missing.example")
	fMiss := fcOn.Collect(context.Background(), infoMiss)
	if fMiss.DomainAge != DomainAgeUnknown {
		t.Fatalf("missing RDAP age = %q, want %q", fMiss.DomainAge, DomainAgeUnknown)
	}
}

type fakeJudge struct {
	fn func(context.Context, JudgeRequest) (JudgeAnswer, error)
}

func (f fakeJudge) Judge(ctx context.Context, req JudgeRequest) (JudgeAnswer, error) {
	return f.fn(ctx, req)
}

func TestJudgeRequestStrictFieldsAndNoLeak(t *testing.T) {
	t.Parallel()

	// Verify JudgeRequest JSON fields strictly match spec 7.8 allowlist.
	allowedFields := map[string]bool{
		"host": true, "port": true, "registrable": true, "already_reached": true,
		"domain_age": true, "popularity": true, "method": true, "path": true,
		"repo": true, "ecosystems": true, "agent": true, "profile": true, "task": true,
	}
	rt := reflect.TypeOf(JudgeRequest{})
	for i := range rt.NumField() {
		tag := strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]
		if !allowedFields[tag] {
			t.Fatalf("unexpected JudgeRequest field %q", tag)
		}
	}

	var capturedBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		capturedBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{\"decision\":\"allow\",\"reason\":\"fits task\",\"scope\":\"session\"}"}}]}`)
	}))
	defer srv.Close()

	mj, err := NewModelJudge(ModelJudgeOptions{
		Endpoint:   srv.URL + "/v1",
		Model:      "test-model",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewModelJudge: %v", err)
	}

	longPath := "/" + strings.Repeat("p", 320) + "?secret_query=SUPER_SECRET_TOKEN&body=LEAK_ME"
	cl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge:    api.ClassifierJudgeModel,
			Endpoint: srv.URL + "/v1",
			Model:    "test-model",
			MaxScope: api.ClassifierScopeOnce,
		},
		Session: SessionContext{
			Agent:      "claude",
			Profile:    "backend",
			Repo:       "github.com/acme/api",
			Ecosystems: []string{"go"},
			Task:       "Integrate Stripe billing API",
		},
		Judge: mj,
	})
	if err != nil {
		t.Fatalf("New classifier: %v", err)
	}
	defer cl.Close()

	res := cl.Classify(context.Background(), Input{
		Host:   "docs.stripe.com",
		Port:   443,
		Method: "GET",
		Path:   longPath,
	})
	if res.Decision != DecisionAllow {
		t.Fatalf("Decision = %q, want allow (res=%+v)", res.Decision, res)
	}
	// Scope must be clamped to once despite model asking for session.
	if res.Scope != api.ClassifierScopeOnce {
		t.Fatalf("Scope = %q, want once (clamped to max_scope)", res.Scope)
	}
	if strings.Contains(capturedBody, "SUPER_SECRET_TOKEN") || strings.Contains(capturedBody, "LEAK_ME") {
		t.Fatalf("judge prompt leaked query string: %s", capturedBody)
	}
	var wire struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(capturedBody), &wire); err != nil {
		t.Fatalf("unmarshal judge HTTP body: %v", err)
	}
	if len(wire.Messages) != 2 {
		t.Fatalf("want 2 messages, got %d", len(wire.Messages))
	}
	var gotReq JudgeRequest
	if err := json.Unmarshal([]byte(wire.Messages[1].Content), &gotReq); err != nil {
		t.Fatalf("user message must be strict JSON JudgeRequest: %v (%s)", err, wire.Messages[1].Content)
	}
	if len(gotReq.Path) > MaxPathBytes {
		t.Fatalf("path len = %d, want <= %d", len(gotReq.Path), MaxPathBytes)
	}
	if gotReq.Task != "Integrate Stripe billing API" || gotReq.Repo != "github.com/acme/api" || gotReq.Agent != "claude" {
		t.Fatalf("session context missing from JudgeRequest: %+v", gotReq)
	}
}

func TestJudgeScopeClamping(t *testing.T) {
	t.Parallel()

	cases := []struct {
		req, max, want string
	}{
		{"once", "once", "once"},
		{"session", "once", "once"},
		{"repo", "once", "once"},
		{"all", "once", "once"},
		{"", "once", "once"},
		{"once", "session", "once"},
		{"session", "session", "session"},
		{"repo", "session", "once"},
		{"all", "session", "once"},
		{"session", "all", "once"},
	}
	for _, tc := range cases {
		if got := ClampScope(tc.req, tc.max); got != tc.want {
			t.Errorf("ClampScope(%q, %q) = %q, want %q", tc.req, tc.max, got, tc.want)
		}
	}
}

func TestJudgeTimeoutAndUnavailableOnce(t *testing.T) {
	t.Parallel()

	var unavailCount atomic.Int32
	cl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge:   api.ClassifierJudgeModel,
			Timeout: "80ms",
		},
		Judge: fakeJudge{fn: func(ctx context.Context, _ JudgeRequest) (JudgeAnswer, error) {
			select {
			case <-time.After(500 * time.Millisecond):
				return JudgeAnswer{Decision: DecisionAllow}, nil
			case <-ctx.Done():
				return JudgeAnswer{}, ctx.Err()
			}
		}},
		OnUnavailable: func(string) {
			unavailCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer cl.Close()

	for i := range 3 {
		res := cl.Classify(context.Background(), Input{
			Host: fmt.Sprintf("slow%d.example.com", i),
			Port: 443,
		})
		if res.Decision != DecisionUnsure {
			t.Fatalf("call %d decision = %q, want unsure", i, res.Decision)
		}
	}
	if got := unavailCount.Load(); got != 1 {
		t.Fatalf("OnUnavailable called %d times, want exactly 1", got)
	}
}

func TestTransparentCapAndLateAnswerInstall(t *testing.T) {
	t.Parallel()

	lateCh := make(chan LateAllowEvent, 1)
	cl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge:    api.ClassifierJudgeModel,
			Timeout:  "500ms",
			MaxScope: api.ClassifierScopeOnce,
		},
		TransparentWait: 60 * time.Millisecond,
		Judge: fakeJudge{fn: func(ctx context.Context, _ JudgeRequest) (JudgeAnswer, error) {
			select {
			case <-time.After(160 * time.Millisecond):
				return JudgeAnswer{Decision: DecisionAllow, Reason: "late ok", Scope: "session"}, nil
			case <-ctx.Done():
				return JudgeAnswer{}, ctx.Err()
			}
		}},
		OnLateAllow: func(ev LateAllowEvent) {
			lateCh <- ev
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer cl.Close()

	start := time.Now()
	res := cl.Classify(context.Background(), Input{
		Host:        "late.example.com",
		Port:        443,
		Transparent: true,
	})
	elapsed := time.Since(start)
	if res.Decision != DecisionUnsure || !res.WaitTimedOut {
		t.Fatalf("transparent fast-return result = %+v, want unsure + WaitTimedOut", res)
	}
	if elapsed > 140*time.Millisecond {
		t.Fatalf("transparent wait took %v, exceeded cap", elapsed)
	}

	select {
	case ev := <-lateCh:
		if ev.Host != "late.example.com" || ev.Port != 443 || ev.Scope != api.ClassifierScopeOnce {
			t.Fatalf("unexpected late allow event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OnLateAllow after transparent cap")
	}
}

func TestJudgeRateLimitAndFiveRefusalCircuitBreaker(t *testing.T) {
	t.Parallel()

	var judgeCalls atomic.Int32
	cl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge: api.ClassifierJudgeModel,
			Rate:  2,
		},
		Judge: fakeJudge{fn: func(_ context.Context, _ JudgeRequest) (JudgeAnswer, error) {
			judgeCalls.Add(1)
			return JudgeAnswer{Decision: DecisionAllow, Reason: "ok", Scope: "once"}, nil
		}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer cl.Close()

	for i := range 2 {
		res := cl.Classify(context.Background(), Input{Host: fmt.Sprintf("ok%d.example.com", i), Port: 443})
		if res.Decision != DecisionAllow {
			t.Fatalf("call %d = %+v, want allow", i, res)
		}
	}
	// 3rd call within 1 minute hits rate limit without calling judge.
	res3 := cl.Classify(context.Background(), Input{Host: "ok3.example.com", Port: 443})
	if res3.Decision != DecisionUnsure || res3.Rule != "classify:rate_limit" {
		t.Fatalf("call 3 = %+v, want unsure classify:rate_limit", res3)
	}
	if judgeCalls.Load() != 2 {
		t.Fatalf("judgeCalls = %d, want 2", judgeCalls.Load())
	}

	// Circuit breaker: 20 refused flows to ONE host count as 1 refusal (spec 7.2);
	// 5 distinct refused hosts pause the classifier and refuse the 6th immediately.
	var denyJudgeCalls atomic.Int32
	cl2, err := New(Options{
		Config: api.ClassifierConfig{
			Judge: api.ClassifierJudgeModel,
			Rate:  50,
		},
		Judge: fakeJudge{fn: func(_ context.Context, _ JudgeRequest) (JudgeAnswer, error) {
			denyJudgeCalls.Add(1)
			return JudgeAnswer{Decision: DecisionDeny, Reason: "nope"}, nil
		}},
	})
	if err != nil {
		t.Fatalf("New cl2: %v", err)
	}
	defer cl2.Close()

	// 20 refused flows to the same host count as 1 refusal, not 5.
	for i := range 20 {
		r := cl2.Classify(context.Background(), Input{Host: "repeat.example.com", Port: 443})
		if r.Decision != DecisionDeny {
			t.Fatalf("repeat deny %d = %+v", i, r)
		}
	}
	if cl2.Paused() {
		t.Fatal("20 refusals to one host must count as 1 refusal, not pause classifier")
	}

	// 4 more distinct refused hosts reach the 5-host threshold.
	for i := 1; i < 5; i++ {
		r := cl2.Classify(context.Background(), Input{Host: fmt.Sprintf("bad%d.example.com", i), Port: 443})
		if r.Decision != DecisionDeny {
			t.Fatalf("deny %d = %+v", i, r)
		}
	}
	if !cl2.Paused() {
		t.Fatal("expected classifier to pause after 5 distinct refused hosts")
	}
	callsAtPause := denyJudgeCalls.Load()
	pausedRes := cl2.Classify(context.Background(), Input{Host: "sixth.example.com", Port: 443})
	if pausedRes.Decision != DecisionDeny || pausedRes.Rule != "classify:paused" {
		t.Fatalf("6th distinct host = %+v, want deny classify:paused", pausedRes)
	}
	if denyJudgeCalls.Load() != callsAtPause {
		t.Fatalf("judge called while paused: got %d, want %d", denyJudgeCalls.Load(), callsAtPause)
	}
	// Fixed checks still block with their specific step rule even while paused.
	fixedRes := cl2.Classify(context.Background(), Input{Host: "webhook.site", Port: 443})
	if fixedRes.Decision != DecisionDeny || fixedRes.Rule != "classify:exfil_host" {
		t.Fatalf("fixed check while paused = %+v, want classify:exfil_host deny", fixedRes)
	}
	cl2.ResetRefusals()
	if cl2.Paused() {
		t.Fatal("expected ResetRefusals to unpause classifier")
	}

	// Step 2 fixed denies under judge = "none" also trigger the 5-distinct-host stop.
	clFixed, err := New(Options{
		Config: api.ClassifierConfig{Judge: api.ClassifierJudgeNone, Unsure: api.ClassifierUnsureAsk},
	})
	if err != nil {
		t.Fatalf("New clFixed: %v", err)
	}
	defer clFixed.Close()
	for range 20 {
		r := clFixed.Classify(context.Background(), Input{Host: "webhook.site", Port: 443})
		if r.Decision != DecisionDeny {
			t.Fatalf("fixed deny repeat = %+v", r)
		}
	}
	if clFixed.Paused() {
		t.Fatal("20 fixed denies to webhook.site must count as 1 refusal")
	}
	for _, host := range []string{"requestcatcher.com", "lhr.life", "oast.fun", "1.2.3.4"} {
		r := clFixed.Classify(context.Background(), Input{Host: host, Port: 443})
		if r.Decision != DecisionDeny {
			t.Fatalf("fixed deny %s = %+v", host, r)
		}
	}
	if !clFixed.Paused() {
		t.Fatal("expected 5 distinct fixed-deny hosts under judge=none to pause classifier")
	}
	sixthFixed := clFixed.Classify(context.Background(), Input{Host: "unknown-sixth.example.com", Port: 443})
	if sixthFixed.Decision != DecisionDeny || sixthFixed.Rule != "classify:paused" {
		t.Fatalf("6th unknown host under judge=none paused = %+v, want deny classify:paused", sixthFixed)
	}
}

func TestRDAPSafetyLazyCollectAndCacheBound(t *testing.T) {
	t.Parallel()

	// CheckRDAPRedirect rejects non-HTTPS downgrades and >= maxRDAPRedirects hops.
	httpReq, _ := http.NewRequest(http.MethodGet, "http://169.254.169.254/latest", nil)
	if err := CheckRDAPRedirect(httpReq, nil); err == nil {
		t.Fatal("CheckRDAPRedirect accepted http:// downgrade")
	}
	httpsReq, _ := http.NewRequest(http.MethodGet, "https://rdap.verisign.com/com/v1/domain/example.com", nil)
	if err := CheckRDAPRedirect(httpsReq, []*http.Request{httpsReq, httpsReq}); err != nil {
		t.Fatalf("CheckRDAPRedirect rejected valid 2nd HTTPS hop: %v", err)
	}
	if err := CheckRDAPRedirect(httpsReq, []*http.Request{httpsReq, httpsReq, httpsReq}); err == nil {
		t.Fatal("CheckRDAPRedirect accepted >= maxRDAPRedirects hops")
	}

	var rdapHits atomic.Int32
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		rdapHits.Add(1)
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = io.WriteString(w, `{"events":[{"eventAction":"registration","eventDate":"2020-01-01T00:00:00Z"}]}`)
	}))
	defer rdapSrv.Close()

	// 1. judge = "none" with rdap = true must NOT hit RDAP.
	tTrue := true
	fcNone, err := NewFactsCollector(FactsOptions{RDAPEnabled: true, RDAPBaseURL: rdapSrv.URL, RDAPClient: rdapSrv.Client()})
	if err != nil {
		t.Fatalf("NewFactsCollector: %v", err)
	}
	clNone, err := New(Options{
		Config: api.ClassifierConfig{Judge: api.ClassifierJudgeNone, RDAP: &tTrue},
		Facts:  fcNone,
	})
	if err != nil {
		t.Fatalf("New clNone: %v", err)
	}
	defer clNone.Close()
	resNone := clNone.Classify(context.Background(), Input{Host: "unknown-none.example.com", Port: 443})
	if resNone.Decision != DecisionUnsure || rdapHits.Load() != 0 {
		t.Fatalf("judge=none hit RDAP %d times (res=%+v), want 0", rdapHits.Load(), resNone)
	}

	// 2. Rate-limited or paused classifier with rdap = true must NOT hit RDAP.
	fcModel, err := NewFactsCollector(FactsOptions{RDAPEnabled: true, RDAPBaseURL: rdapSrv.URL, RDAPClient: rdapSrv.Client()})
	if err != nil {
		t.Fatalf("NewFactsCollector: %v", err)
	}
	clModel, err := New(Options{
		Config: api.ClassifierConfig{Judge: api.ClassifierJudgeModel, Rate: 1, RDAP: &tTrue},
		Facts:  fcModel,
		Judge: fakeJudge{fn: func(context.Context, JudgeRequest) (JudgeAnswer, error) {
			return JudgeAnswer{Decision: DecisionDeny, Reason: "no"}, nil
		}},
	})
	if err != nil {
		t.Fatalf("New clModel: %v", err)
	}
	defer clModel.Close()
	_ = clModel.Classify(context.Background(), Input{Host: "first-rdap.example.com", Port: 443})
	if rdapHits.Load() != 1 {
		t.Fatalf("first judge call RDAP hits = %d, want 1", rdapHits.Load())
	}
	// Second call hits rate limit -> must NOT trigger RDAP.
	resRate := clModel.Classify(context.Background(), Input{Host: "second-rate.example.com", Port: 443})
	if resRate.Rule != "classify:rate_limit" || rdapHits.Load() != 1 {
		t.Fatalf("rate-limited call hit RDAP: hits=%d res=%+v", rdapHits.Load(), resRate)
	}
	// Trigger pause -> must NOT trigger RDAP.
	for i := range 5 {
		clModel.RecordRefusal(fmt.Sprintf("refused%d.example.com", i))
	}
	resPaused := clModel.Classify(context.Background(), Input{Host: "third-paused.example.com", Port: 443})
	if resPaused.Decision != DecisionDeny || resPaused.Rule != "classify:paused" || rdapHits.Load() != 1 {
		t.Fatalf("paused call hit RDAP: hits=%d res=%+v", rdapHits.Load(), resPaused)
	}

	// 3. rdapCache stays strictly bounded at maxRDAPCacheEntries.
	baseNow := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	fcBound, err := NewFactsCollector(FactsOptions{Now: func() time.Time { return baseNow }})
	if err != nil {
		t.Fatalf("NewFactsCollector: %v", err)
	}
	fcBound.mu.Lock()
	for i := range maxRDAPCacheEntries + 50 {
		fcBound.storeRDAPCacheLocked(fmt.Sprintf("d%d.example", i), DomainAgeEstablished, baseNow.Add(time.Duration(i)*time.Second))
	}
	gotSize := len(fcBound.rdapCache)
	fcBound.mu.Unlock()
	if gotSize > maxRDAPCacheEntries {
		t.Fatalf("rdapCache size = %d, exceeds cap %d", gotSize, maxRDAPCacheEntries)
	}
}

func TestAnthropicModelJudgeAndCommandJudge(t *testing.T) {
	var gotAPIKey string
	var gotVersion string
	var mu sync.Mutex
	anthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAPIKey = r.Header.Get("x-api-key")
		gotVersion = r.Header.Get("anthropic-version")
		mu.Unlock()
		if r.URL.Path != "/v1/messages" {
			http.Error(w, "bad path", http.StatusNotFound)
			return
		}
		resp := map[string]any{
			"content": []map[string]string{{
				"type": "text",
				"text": "```json\n{\"decision\":\"allow\",\"reason\":\"matches repo\",\"scope\":\"once\"}\n```",
			}},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer anthSrv.Close()

	// Verify bare https://api.anthropic.com normalises to /v1/messages.
	bareAnth, err := NewModelJudge(ModelJudgeOptions{
		Endpoint: "https://api.anthropic.com",
		Model:    "claude-haiku-4-5",
	})
	if err != nil {
		t.Fatalf("NewModelJudge bare anthropic: %v", err)
	}
	if bareAnth.endpoint != "https://api.anthropic.com/v1/messages" || !bareAnth.isAnthropic {
		t.Fatalf("bare anthropic endpoint = %q (isAnthropic=%v)", bareAnth.endpoint, bareAnth.isAnthropic)
	}

	mj, err := NewModelJudge(ModelJudgeOptions{
		Endpoint:   anthSrv.URL + "/v1/messages",
		Model:      "claude-haiku-4-5",
		KeyFunc:    func(string) string { return "sk-ant-test-secret" },
		HTTPClient: anthSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewModelJudge anthropic: %v", err)
	}
	ans, err := mj.Judge(context.Background(), JudgeRequest{Host: "docs.stripe.com", Port: 443, Task: "billing"})
	if err != nil {
		t.Fatalf("Anthropic Judge: %v", err)
	}
	if ans.Decision != DecisionAllow || ans.Reason != "matches repo" {
		t.Fatalf("unexpected Anthropic answer: %+v", ans)
	}
	mu.Lock()
	if gotAPIKey != "sk-ant-test-secret" || gotVersion != anthropicAPIVersion {
		mu.Unlock()
		t.Fatalf("headers key=%q version=%q", gotAPIKey, gotVersion)
	}
	mu.Unlock()

	// CommandJudge invoking this test binary in helper mode (portable, no shell).
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cj, err := NewCommandJudge(fmt.Sprintf("%q -test.run=^TestJudgeHelperProcess$", exe))
	if err != nil {
		t.Fatalf("NewCommandJudge: %v", err)
	}
	t.Setenv("CLASSIFY_TEST_HELPER", "1")
	cmdAns, err := cj.Judge(context.Background(), JudgeRequest{
		Host: "api.stripe.com",
		Port: 443,
		Task: "Stripe webhook verification",
	})
	if err != nil {
		t.Fatalf("CommandJudge: %v", err)
	}
	if cmdAns.Decision != DecisionAllow || !strings.Contains(cmdAns.Reason, "Stripe") {
		t.Fatalf("CommandJudge answer = %+v", cmdAns)
	}
}

// TestJudgeHelperProcess acts as a portable command judge subprocess when
// CLASSIFY_TEST_HELPER=1 is set.
func TestJudgeHelperProcess(t *testing.T) {
	if os.Getenv("CLASSIFY_TEST_HELPER") != "1" {
		return
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(2)
	}
	var req JudgeRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		os.Exit(3)
	}
	ans := JudgeAnswer{Decision: DecisionUnsure, Reason: "unknown host"}
	if strings.Contains(strings.ToLower(req.Task), "stripe") && req.Host == "api.stripe.com" {
		ans = JudgeAnswer{Decision: DecisionAllow, Reason: "matches Stripe task", Scope: "session"}
	}
	_ = json.NewEncoder(os.Stdout).Encode(ans)
	os.Exit(0)
}

func TestClassifierCloseConcurrentWithClassify(t *testing.T) {
	t.Parallel()

	rdapOff := false
	for iter := range 25 {
		var closed atomic.Bool
		var lateAfterClose atomic.Int32
		cl, err := New(Options{
			Config: api.ClassifierConfig{
				Judge:    api.ClassifierJudgeModel,
				Endpoint: "http://127.0.0.1:11434/v1",
				Model:    "test-model",
				Rate:     200,
				RDAP:     &rdapOff,
			},
			TransparentWait: time.Millisecond,
			Judge: fakeJudge{fn: func(ctx context.Context, _ JudgeRequest) (JudgeAnswer, error) {
				select {
				case <-time.After(2 * time.Millisecond):
					return JudgeAnswer{Decision: DecisionAllow, Scope: "once", Reason: "ok"}, nil
				case <-ctx.Done():
					return JudgeAnswer{}, ctx.Err()
				}
			}},
			OnLateAllow: func(LateAllowEvent) {
				if closed.Load() {
					lateAfterClose.Add(1)
				}
			},
		})
		if err != nil {
			t.Fatalf("New iter %d: %v", iter, err)
		}

		var wg sync.WaitGroup
		for g := range 8 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for k := range 4 {
					_ = cl.Classify(context.Background(), Input{
						Host:        fmt.Sprintf("h-%d-%d.example.com", id, k),
						Port:        443,
						Transparent: true,
					})
				}
			}(g)
		}

		time.Sleep(time.Millisecond)
		cl.Close()
		closed.Store(true)
		wg.Wait()

		if n := lateAfterClose.Load(); n != 0 {
			t.Fatalf("iter %d: %d late-allow callbacks fired after Close()", iter, n)
		}
	}
}

func TestCoalescedTransparentJoinReceivesLateAllow(t *testing.T) {
	t.Parallel()

	judgeStarted := make(chan struct{})
	releaseJudge := make(chan struct{})
	lateCh := make(chan LateAllowEvent, 2)

	cl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge:    api.ClassifierJudgeModel,
			Timeout:  "2s",
			MaxScope: api.ClassifierScopeOnce,
		},
		TransparentWait: 40 * time.Millisecond,
		Judge: fakeJudge{fn: func(ctx context.Context, _ JudgeRequest) (JudgeAnswer, error) {
			close(judgeStarted)
			select {
			case <-releaseJudge:
				return JudgeAnswer{Decision: DecisionAllow, Reason: "coalesced allow", Scope: "session"}, nil
			case <-ctx.Done():
				return JudgeAnswer{}, ctx.Err()
			}
		}},
		OnLateAllow: func(ev LateAllowEvent) {
			lateCh <- ev
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer cl.Close()

	explicitDone := make(chan Result, 1)
	go func() {
		explicitDone <- cl.Classify(context.Background(), Input{
			Host:        "coalesce.example.com",
			Port:        443,
			Transparent: false,
		})
	}()

	<-judgeStarted
	transRes := cl.Classify(context.Background(), Input{
		Host:        "coalesce.example.com",
		Port:        443,
		Transparent: true,
	})
	if transRes.Decision != DecisionUnsure || !transRes.WaitTimedOut {
		t.Fatalf("transparent coalesced result = %+v, want unsure + WaitTimedOut", transRes)
	}

	close(releaseJudge)
	expRes := <-explicitDone
	if expRes.Decision != DecisionAllow {
		t.Fatalf("explicit result = %+v, want allow", expRes)
	}

	select {
	case ev := <-lateCh:
		if ev.Host != "coalesce.example.com" || ev.Port != 443 || ev.Scope != api.ClassifierScopeOnce {
			t.Fatalf("unexpected late allow event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("OnLateAllow did not fire for transparent waiter coalesced onto explicit call")
	}
}

func TestTransparentDirectAllowDoesNotDoubleFireLateAllow(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	curNow := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}
	var lateCount atomic.Int32
	cl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge:    api.ClassifierJudgeModel,
			Timeout:  "2s",
			MaxScope: api.ClassifierScopeOnce,
		},
		TransparentWait: 500 * time.Millisecond,
		Now:             nowFn,
		Judge: fakeJudge{fn: func(_ context.Context, _ JudgeRequest) (JudgeAnswer, error) {
			// Advance logical clock past TransparentWait while finishing well before the real timer.
			mu.Lock()
			curNow = curNow.Add(600 * time.Millisecond)
			mu.Unlock()
			return JudgeAnswer{Decision: DecisionAllow, Reason: "fast enough", Scope: "once"}, nil
		}},
		OnLateAllow: func(LateAllowEvent) {
			lateCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	res := cl.Classify(context.Background(), Input{
		Host:        "boundary.example.com",
		Port:        443,
		Transparent: true,
	})
	cl.Close()

	if res.Decision != DecisionAllow || res.WaitTimedOut {
		t.Fatalf("result = %+v, want direct DecisionAllow without WaitTimedOut", res)
	}
	if got := lateCount.Load(); got != 0 {
		t.Fatalf("OnLateAllow fired %d times after direct allow, want 0", got)
	}
}

func TestRefusalCircuitBreakerBoundsTrackedHosts(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	curNow := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}

	cl, err := New(Options{
		Config: api.ClassifierConfig{Judge: api.ClassifierJudgeNone},
		Now:    nowFn,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer cl.Close()

	for i := range 200 {
		res := cl.Classify(context.Background(), Input{
			Host: fmt.Sprintf("sub%d.webhook.site", i),
			Port: 443,
		})
		if res.Decision != DecisionDeny {
			t.Fatalf("sub%d.webhook.site = %+v, want deny", i, res)
		}
	}
	cl.mu.Lock()
	gotTracked := len(cl.refusals)
	cl.mu.Unlock()
	if gotTracked > api.ClassifierRefusalLimit {
		t.Fatalf("tracked refusal hosts = %d, want <= %d", gotTracked, api.ClassifierRefusalLimit)
	}
	if !cl.Paused() {
		t.Fatal("expected classifier to be paused")
	}

	// Advancing past the refusal window clears the pause cleanly.
	mu.Lock()
	curNow = curNow.Add(api.ClassifierRefusalWindow + time.Second)
	mu.Unlock()
	if cl.Paused() {
		t.Fatal("expected classifier to unpause after refusal window elapsed")
	}
}

func TestParseJudgeAnswerJSONRejectsTrailingData(t *testing.T) {
	t.Parallel()

	bad := []string{
		`{"decision":"allow","reason":"ok","scope":"once"} {"decision":"deny","reason":"second"}`,
		`{"decision":"allow","reason":"ok","scope":"once"} extra prose`,
		"```json\n{\"decision\":\"allow\",\"reason\":\"ok\"} trailing\n```",
	}
	for _, raw := range bad {
		if ans, ok := ParseJudgeAnswerJSON([]byte(raw)); ok {
			t.Errorf("ParseJudgeAnswerJSON(%q) = (%+v, true), want ok=false", raw, ans)
		}
	}
	if ans, ok := ParseJudgeAnswerJSON([]byte("  {\"decision\":\"allow\",\"reason\":\"ok\",\"scope\":\"once\"} \n\t ")); !ok || ans.Decision != DecisionAllow {
		t.Fatalf("valid JSON with trailing whitespace failed: (%+v, %v)", ans, ok)
	}
}

func TestLoadPopularityFileRejectsSymlink(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.csv")
	if err := os.WriteFile(realPath, []byte("1,example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.csv")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := loadPopularityFile(linkPath); err == nil {
		t.Fatal("loadPopularityFile accepted symlink, want rejection")
	}

	// Byte limit and entry cap must both be enforced on regular files.
	bigPath := filepath.Join(dir, "many.csv")
	var sb strings.Builder
	for i := 1; i <= 50; i++ {
		fmt.Fprintf(&sb, "%d,host%d.example\n", i, i)
	}
	if err := os.WriteFile(bigPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPopularityFileWithLimit(bigPath, 64, 100); err == nil {
		t.Fatal("loadPopularityFileWithLimit accepted file exceeding byte limit")
	}
	ranks, err := loadPopularityFileWithLimit(bigPath, 4096, 10)
	if err != nil {
		t.Fatalf("loadPopularityFileWithLimit entry cap: %v", err)
	}
	if len(ranks) != 10 {
		t.Fatalf("ranks len = %d, want 10 (capped)", len(ranks))
	}
}

func TestFixedRulesPathChecksNormaliseIDNHost(t *testing.T) {
	t.Parallel()

	rs, err := LoadRules([]byte(`
[[paths]]
host = "xn--bcher-kva.example"
methods = ["POST"]
path = "/hook/*"
reason = "test idn path deny"
source = "https://example.com"
`))
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	if !rs.HasPathRule("BÜCHER.EXAMPLE.") {
		t.Fatal("HasPathRule missed Unicode IDN host")
	}
	if got, denied := rs.CheckPath("BÜCHER.EXAMPLE.", "POST", "/hook/123"); !denied || got.Step != "exfil_path" {
		t.Fatalf("CheckPath(IDN) = (%+v, %v), want exfil_path deny", got, denied)
	}
}

type trackingCloseIdleTransport struct {
	base   http.RoundTripper
	closed atomic.Int32
}

func (tr *trackingCloseIdleTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return tr.base.RoundTrip(r)
}

func (tr *trackingCloseIdleTransport) CloseIdleConnections() {
	tr.closed.Add(1)
}

func TestClassifierCloseClosesJudgeAndRDAPTransports(t *testing.T) {
	t.Parallel()

	// Default ModelJudge and FactsCollector transports must set IdleConnTimeout > 0.
	defaultMJ, err := NewModelJudge(ModelJudgeOptions{
		Endpoint: "https://api.openai.com/v1",
		Model:    "gpt-test",
	})
	if err != nil {
		t.Fatalf("NewModelJudge: %v", err)
	}
	if tr, ok := defaultMJ.client.Transport.(*http.Transport); !ok || tr.IdleConnTimeout <= 0 {
		t.Fatalf("default ModelJudge transport IdleConnTimeout = %v, want > 0", tr)
	}
	defaultFC, err := NewFactsCollector(FactsOptions{RDAPEnabled: true})
	if err != nil {
		t.Fatalf("NewFactsCollector: %v", err)
	}
	if tr, ok := defaultFC.rdapClient.Transport.(*http.Transport); !ok || tr.IdleConnTimeout <= 0 {
		t.Fatalf("default FactsCollector RDAP transport IdleConnTimeout = %v, want > 0", tr)
	}

	judgeTr := &trackingCloseIdleTransport{base: http.DefaultTransport}
	rdapTr := &trackingCloseIdleTransport{base: http.DefaultTransport}
	mj, err := NewModelJudge(ModelJudgeOptions{
		Endpoint:   "http://127.0.0.1:11434/v1",
		Model:      "test-model",
		HTTPClient: &http.Client{Transport: judgeTr},
	})
	if err != nil {
		t.Fatalf("NewModelJudge custom: %v", err)
	}
	rdapOn := true
	cl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge:    api.ClassifierJudgeModel,
			Endpoint: "http://127.0.0.1:11434/v1",
			Model:    "test-model",
			RDAP:     &rdapOn,
		},
		Judge:      mj,
		RDAPClient: &http.Client{Transport: rdapTr},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cl.Close()
	if judgeTr.closed.Load() < 1 {
		t.Fatalf("judge transport CloseIdleConnections calls = %d, want >= 1", judgeTr.closed.Load())
	}
	if rdapTr.closed.Load() < 1 {
		t.Fatalf("RDAP transport CloseIdleConnections calls = %d, want >= 1", rdapTr.closed.Load())
	}
}
