package egress

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

func TestAgentPathScopedEgressCopilotLocked(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "copilot-test",
		Agent:   "copilot",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownDeny},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Path-scoped agent egress hosts must connect in intercept mode and enable
	// path-rule anti-smuggling checks (spec 8.6, 17.9).
	for _, host := range []string{"github.com", "api.github.com"} {
		dec := eng.Decide(Request{Host: host, Port: 443})
		if dec.Action != ActionAllow || dec.Mode != ModeIntercept || dec.Rule != "agent:copilot" {
			t.Errorf("Decide(%s:443) = %+v, want allow intercept agent:copilot", host, dec)
		}
		if !eng.HasPathRule(host, 443) {
			t.Errorf("HasPathRule(%s, 443) = false, want true", host)
		}
	}

	// Allowed exact and prefix paths pass both DecideHTTP and CheckServiceRequest
	// under locked preset (lifting static service:mint on github.com/login/*).
	for _, req := range []Request{
		{Host: "github.com", Port: 443, Method: http.MethodPost, Path: "/login/device/code"},
		{Host: "github.com", Port: 443, Method: http.MethodPost, Path: "/login/oauth/access_token"},
		{Host: "api.github.com", Port: 443, Method: http.MethodGet, Path: "/user"},
		{Host: "api.github.com", Port: 443, Method: http.MethodGet, Path: "/copilot_internal/v2/token"},
		{Host: "api.github.com", Port: 443, Method: http.MethodGet, Path: "/copilot_internal/"},
	} {
		dec := eng.DecideHTTP(req)
		if dec.Action != ActionAllow || dec.Rule != "agent:copilot" {
			t.Errorf("DecideHTTP(%s %s%s) = %+v, want allow agent:copilot", req.Method, req.Host, req.Path, dec)
		}
		sdec := eng.CheckServiceRequest(req.Host, req.Port, req.Method, req.Path, nil)
		if !sdec.Allowed {
			t.Errorf("CheckServiceRequest(%s %s%s) = %+v, want allowed", req.Method, req.Host, req.Path, sdec)
		}
	}

	// Non-allowlisted GitHub mint endpoints remain denied by CheckServiceRequest.
	for _, path := range []string{"/user/keys", "/user/gpg_keys"} {
		sdec := eng.CheckServiceRequest("api.github.com", 443, http.MethodPost, path, nil)
		if sdec.Allowed || sdec.Rule != "service:mint" {
			t.Errorf("CheckServiceRequest(POST api.github.com%s) = %+v, want deny service:mint", path, sdec)
		}
	}

	// Paths outside the agent's declared exact/prefix rules are denied with method_path.
	for _, req := range []Request{
		{Host: "github.com", Port: 443, Method: http.MethodGet, Path: "/org/repo"},
		{Host: "github.com", Port: 443, Method: http.MethodGet, Path: "/login"},
		{Host: "api.github.com", Port: 443, Method: http.MethodGet, Path: "/repos/org/repo"},
		{Host: "api.github.com", Port: 443, Method: http.MethodPost, Path: "/user/repos"},
		{Host: "api.github.com", Port: 443, Method: http.MethodPost, Path: "/user/keys"},
		{Host: "api.github.com", Port: 443, Method: http.MethodGet, Path: "/copilot_internal_other"},
	} {
		dec := eng.DecideHTTP(req)
		if dec.Action != ActionDeny || dec.Rule != "method_path" {
			t.Errorf("DecideHTTP(%s %s%s) = %+v, want deny method_path", req.Method, req.Host, req.Path, dec)
		}
	}

	// Whole-host and wildcard agent entries continue to work; wildcard never matches apex.
	for _, host := range []string{"api.githubcopilot.com", "copilot-proxy.githubusercontent.com"} {
		if dec := eng.Decide(Request{Host: host, Port: 443}); dec.Action != ActionAllow || dec.Rule != "agent:copilot" {
			t.Errorf("Decide(%s:443) = %+v, want allow agent:copilot", host, dec)
		}
	}
	if dec := eng.Decide(Request{Host: "githubcopilot.com", Port: 443}); dec.Action != ActionDeny {
		t.Errorf("Decide(githubcopilot.com:443) = %+v, want deny (apex of *.githubcopilot.com)", dec)
	}

	// Explicit deny beats a path-scoped agent rule.
	if err := eng.Deny("POST github.com/login/device/code"); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	if dec := eng.DecideHTTP(Request{Host: "github.com", Port: 443, Method: http.MethodPost, Path: "/login/device/code"}); dec.Action != ActionDeny {
		t.Errorf("explicit deny over agent path rule = %+v, want deny", dec)
	}

	// Offline grant.Decide (policy check) enforces the same path-scoped agent rules.
	merged := &api.Policy{
		Sandbox: api.LayerSandbox{Preset: "locked"},
		Network: api.LayerNetwork{Unknown: "deny"},
	}
	now := time.Now()
	if d := grant.Decide(merged, string(api.DoorNet), "api.github.com/user", "copilot", now); d.Action != "allow" || d.Layer != "built-in:agent:copilot" {
		t.Errorf("grant.Decide(api.github.com/user) = %+v, want allow built-in:agent:copilot", d)
	}
	if d := grant.Decide(merged, string(api.DoorNet), "api.github.com/copilot_internal/v2/token", "copilot", now); d.Action != "allow" || d.Layer != "built-in:agent:copilot" {
		t.Errorf("grant.Decide(api.github.com/copilot_internal/v2/token) = %+v, want allow built-in:agent:copilot", d)
	}
	if d := grant.Decide(merged, string(api.DoorNet), "api.github.com/repos/org/repo", "copilot", now); d.Action != "deny" {
		t.Errorf("grant.Decide(api.github.com/repos/org/repo) = %+v, want deny", d)
	}
}

func TestAgentPathScopedEgressCopilotInterceptRoundTrip(t *testing.T) {
	doReq := func(t *testing.T, cl *http.Client, method, rawURL string) int {
		t.Helper()
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader(`{}`)
		}
		req, err := http.NewRequest(method, rawURL, body)
		if err != nil {
			t.Fatalf("NewRequest(%s %s): %v", method, rawURL, err)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatalf("Do(%s %s): %v", method, rawURL, err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	t.Run("locked allows copilot login endpoints and denies non-allowlisted paths", func(t *testing.T) {
		h := newInterceptHarness(t, Config{
			Session: "copilot-locked",
			Agent:   "copilot",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Unknown: UnknownDeny},
		}, true)
		cl := h.client(t, false)

		for _, tc := range []struct {
			method string
			url    string
			want   int
		}{
			{http.MethodPost, "https://github.com/login/device/code", http.StatusOK},
			{http.MethodPost, "https://github.com/login/oauth/access_token", http.StatusOK},
			{http.MethodGet, "https://api.github.com/user", http.StatusOK},
			{http.MethodGet, "https://api.github.com/copilot_internal/v2/token", http.StatusOK},
			{http.MethodPost, "https://api.github.com/user/keys", http.StatusForbidden},
			{http.MethodGet, "https://github.com/org/repo", http.StatusForbidden},
		} {
			if got := doReq(t, cl, tc.method, tc.url); got != tc.want {
				t.Errorf("%s %s = %d, want %d", tc.method, tc.url, got, tc.want)
			}
		}

		if err := h.engine.Deny("POST github.com/login/device/code"); err != nil {
			t.Fatalf("Deny: %v", err)
		}
		if got := doReq(t, cl, http.MethodPost, "https://github.com/login/device/code"); got != http.StatusForbidden {
			t.Errorf("after explicit deny POST github.com/login/device/code = %d, want 403", got)
		}
	})

	t.Run("balanced allows copilot login endpoints while keeping service:mint on other GitHub mint endpoints", func(t *testing.T) {
		h := newInterceptHarness(t, Config{
			Session: "copilot-balanced",
			Agent:   "copilot",
			Sandbox: SandboxConfig{Preset: PresetBalanced},
			Network: NetworkConfig{Unknown: UnknownDeny},
		}, true)
		cl := h.client(t, false)

		for _, u := range []string{
			"https://github.com/login/device/code",
			"https://github.com/login/oauth/access_token",
		} {
			if got := doReq(t, cl, http.MethodPost, u); got != http.StatusOK {
				t.Errorf("POST %s = %d, want 200", u, got)
			}
		}
		if got := doReq(t, cl, http.MethodPost, "https://api.github.com/user/keys"); got != http.StatusForbidden {
			t.Errorf("POST https://api.github.com/user/keys = %d, want 403", got)
		}
		sawMintDeny := false
		for _, ev := range h.events() {
			if ev.Host == "api.github.com" && ev.Path == "/user/keys" && ev.Rule == "service:mint" && ev.Decision == string(ActionDeny) {
				sawMintDeny = true
			}
		}
		if !sawMintDeny {
			t.Errorf("expected service:mint audit deny for POST api.github.com/user/keys, got %+v", h.events())
		}
	})
}
