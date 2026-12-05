package egress

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/grant"
)

func TestParsePolicyTOML(t *testing.T) {
	raw := `
session = "devbox/auth-fix"
agent = "claude"

[sandbox]
preset = "balanced"

[network]
allow = ["api.stripe.com", "*.internal.example:8443", "example.com:80"]
deny = ["pastebin.com", "registry.npmjs.org"]
unknown = "deny"

[lock]
network.deny = ["evil.example"]
`
	cfg, err := ParsePolicy([]byte(raw))
	if err != nil {
		t.Fatalf("ParsePolicy failed: %v", err)
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	// Any deny wins over preset and allow.
	if dec := eng.Decide(Request{Host: "registry.npmjs.org", Port: 443}); dec.Action != ActionDeny {
		t.Errorf("registry.npmjs.org should be denied by explicit deny over balanced preset: %+v", dec)
	}
	if dec := eng.Decide(Request{Host: "pastebin.com", Port: 80}); dec.Action != ActionDeny {
		t.Errorf("pastebin.com:80 should be denied by port-less deny: %+v", dec)
	}
	if dec := eng.Decide(Request{Host: "evil.example", Port: 443}); dec.Action != ActionDeny || !strings.HasPrefix(dec.Rule, "lock:") {
		t.Errorf("evil.example should be denied by lock: %+v", dec)
	}

	// Explicit allows, wildcards and ports.
	if dec := eng.Decide(Request{Host: "api.stripe.com", Port: 443}); dec.Action != ActionAllow {
		t.Errorf("api.stripe.com:443 = %+v, want allow", dec)
	}
	if dec := eng.Decide(Request{Host: "api.stripe.com", Port: 80}); dec.Action != ActionDeny {
		t.Errorf("api.stripe.com:80 = %+v, want deny (default allow port is 443)", dec)
	}
	if dec := eng.Decide(Request{Host: "a.b.internal.example", Port: 8443}); dec.Action != ActionAllow {
		t.Errorf("a.b.internal.example:8443 = %+v, want allow", dec)
	}
	if dec := eng.Decide(Request{Host: "internal.example", Port: 8443}); dec.Action != ActionDeny {
		t.Errorf("wildcard apex internal.example should not match *.internal.example: %+v", dec)
	}
	if dec := eng.Decide(Request{Host: "notinternal.example", Port: 8443}); dec.Action != ActionDeny {
		t.Errorf("notinternal.example should not match *.internal.example: %+v", dec)
	}
	if dec := eng.Decide(Request{Host: "example.com", Port: 80}); dec.Action != ActionAllow {
		t.Errorf("example.com:80 = %+v, want allow", dec)
	}
	// Model hosts are never allowed for direct CONNECT (they use the gateway).
	if dec := eng.Decide(Request{Host: "api.anthropic.com", Port: 443}); dec.Action != ActionDeny || dec.Rule != "gateway:api.anthropic.com" {
		t.Errorf("api.anthropic.com:443 = %+v, want deny by gateway rule", dec)
	}
	if dec := eng.Decide(Request{Host: "platform.claude.com", Port: 443}); dec.Action != ActionAllow {
		t.Errorf("platform.claude.com:443 = %+v, want allow", dec)
	}
	if dec := eng.Decide(Request{Host: "pypi.org", Port: 443}); dec.Action != ActionAllow {
		t.Errorf("pypi.org:443 = %+v, want allow", dec)
	}
}

func TestParsePolicyRejectsUnknownKeyAndBadTOML(t *testing.T) {
	if _, err := ParsePolicy([]byte("session = \"a/b\"\n\nnot valid = [toml\n")); err == nil ||
		!strings.Contains(err.Error(), "Try:") || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("bad TOML err = %v, want error with line 3 and Try: hint", err)
	}
	if _, err := ParsePolicy([]byte("[network]\nunknown_key = true\n")); err == nil ||
		!strings.Contains(err.Error(), "Try:") ||
		!strings.Contains(err.Error(), "network.unknown_key") ||
		!strings.Contains(err.Error(), "line 2, column 1") {
		t.Errorf("unknown key err = %v, want error with key, line 2 column 1, and Try: hint", err)
	}
	if _, err := ParsePolicy([]byte("[lock]\nnetwork.unknown = [\"evil.example\"]\n")); err == nil ||
		!strings.Contains(err.Error(), "Try:") ||
		!strings.Contains(err.Error(), "lock.network.unknown") ||
		!strings.Contains(err.Error(), "line 2") {
		t.Errorf("unknown dotted lock key err = %v, want error with lock.network.unknown, line 2, and Try: hint", err)
	}
	if _, err := ParsePolicy([]byte("[network]\nmodel_budget = \"not-an-int\"\n")); err == nil ||
		!strings.Contains(err.Error(), "Try:") ||
		!strings.Contains(err.Error(), "line 2") {
		t.Errorf("wrong type err = %v, want error with line 2 and Try: hint", err)
	}
}

func TestParsePolicyLockAndDottedKeyForms(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		wantLocks []string
	}{
		{
			name: "lock deny",
			raw: `
[lock]
deny = ["a.example"]
`,
			wantLocks: []string{"a.example"},
		},
		{
			name: "lock dotted network.deny",
			raw: `
[lock]
network.deny = ["b.example"]
`,
			wantLocks: []string{"b.example"},
		},
		{
			name: "lock both deny and network.deny",
			raw: `
[lock]
deny = ["a.example"]
network.deny = ["b.example"]
`,
			wantLocks: []string{"a.example", "b.example"},
		},
		{
			name: "lock.network subtable",
			raw: `
[lock.network]
deny = ["c.example"]
`,
			wantLocks: []string{"c.example"},
		},
		{
			name: "lock network inline table",
			raw: `
[lock]
network = { deny = ["inline.example"] }
`,
			wantLocks: []string{"inline.example"},
		},
		{
			name: "top-level dotted keys",
			raw: `
sandbox.preset = "open"
lock.deny = ["d.example"]
lock.network.deny = ["e.example"]
network.model_tools.anthropic = ["web_search"]
`,
			wantLocks: []string{"d.example", "e.example"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParsePolicy([]byte(tc.raw))
			if err != nil {
				t.Fatalf("ParsePolicy(%s): %v", tc.name, err)
			}
			if tc.name == "top-level dotted keys" {
				if cfg.Sandbox.Preset != PresetOpen {
					t.Errorf("preset = %q, want open", cfg.Sandbox.Preset)
				}
				if got := cfg.Network.ModelTools["anthropic"]; len(got) != 1 || got[0] != "web_search" {
					t.Errorf("model_tools[anthropic] = %v, want [web_search]", got)
				}
			}
			eng, err := NewEngine(cfg)
			if err != nil {
				t.Fatalf("NewEngine(%s): %v", tc.name, err)
			}
			for _, host := range tc.wantLocks {
				if dec := eng.Decide(Request{Host: host, Port: 443}); dec.Action != ActionDeny || !strings.HasPrefix(dec.Rule, "lock:") {
					t.Errorf("%s: %s = %+v, want lock deny", tc.name, host, dec)
				}
				if err := eng.Allow(host); err == nil {
					t.Errorf("%s: live Allow(%s) succeeded despite lock", tc.name, host)
				}
			}
		})
	}
}

func TestLockedPresetAgentEgress(t *testing.T) {
	for _, tc := range []struct {
		agent        string
		allowed      []string
		gatewayHosts []string
		denied       []string
	}{
		{
			agent:        "claude",
			allowed:      []string{"platform.claude.com", "claude.ai", "claude.com", "sso.claude.com"},
			gatewayHosts: []string{"api.anthropic.com"},
			denied:       []string{"mcp-proxy.anthropic.com", "downloads.claude.ai", "registry.npmjs.org", "example.com"},
		},
		{
			agent:        "codex",
			allowed:      []string{"auth.openai.com"},
			gatewayHosts: []string{"api.openai.com", "chatgpt.com"},
			denied:       []string{"registry.npmjs.org", "example.com"},
		},
	} {
		t.Run(tc.agent, func(t *testing.T) {
			eng, err := NewEngine(Config{
				Session: "box/s1",
				Agent:   tc.agent,
				Sandbox: SandboxConfig{Preset: PresetLocked},
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range tc.allowed {
				if dec := eng.Decide(Request{Host: h, Port: 443}); dec.Action != ActionAllow {
					t.Errorf("%s locked: %s:443 = %+v, want allow", tc.agent, h, dec)
				}
				if dec := eng.Decide(Request{Host: h, Port: 80}); dec.Action != ActionDeny {
					t.Errorf("%s locked: %s:80 = %+v, want deny", tc.agent, h, dec)
				}
			}
			for _, h := range tc.gatewayHosts {
				dec := eng.Decide(Request{Host: h, Port: 443})
				if dec.Action != ActionDeny || dec.Rule != "gateway:"+h {
					t.Errorf("%s locked: direct CONNECT to model host %s = %+v, want gateway deny", tc.agent, h, dec)
				}
				if d := eng.DecideDNS(h); d.Action != ActionDeny {
					t.Errorf("%s locked: direct DNS to model host %s = %+v, want deny", tc.agent, h, d)
				}
			}
			for _, h := range tc.denied {
				dec := eng.Decide(Request{Host: h, Port: 443})
				if dec.Action != ActionDeny {
					t.Errorf("%s locked: %s:443 = %+v, want deny", tc.agent, h, dec)
				}
				wantHint := brand.Name + " policy allow " + h + " --in box/s1"
				if !strings.Contains(dec.Why, wantHint) {
					t.Errorf("deny hint = %q, want substring %q", dec.Why, wantHint)
				}
			}
		})
	}
}

func TestModelHostsNeverAllowedForDirectConnect(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "dev/open",
		Agent:   "claude",
		Sandbox: SandboxConfig{Preset: PresetOpen},
		Network: NetworkConfig{
			Allow: []string{"api.anthropic.com", "api.openai.com"},
		},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	for _, host := range []string{"api.anthropic.com", "api.openai.com"} {
		if dec := eng.Decide(Request{Host: host, Port: 443}); dec.Action != ActionDeny || dec.Rule != "gateway:"+host {
			t.Errorf("open preset + explicit allow for %s = %+v, want gateway deny", host, dec)
		}
		if err := eng.Allow(host); err == nil {
			t.Errorf("live Allow(%s) unexpectedly succeeded", host)
		}
		if dec := eng.DecideGateway(host, 443, "", ""); dec.Action != ActionAllow || dec.Mode != ModeGateway {
			t.Errorf("DecideGateway(%s) = %+v, want allow/gateway", host, dec)
		}
	}
	// Explicit deny or lock still beats the gateway route (deny wins).
	if err := eng.Deny("api.anthropic.com"); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	if dec := eng.DecideGateway("api.anthropic.com", 443, "", ""); dec.Action != ActionDeny {
		t.Errorf("DecideGateway after Deny = %+v, want deny", dec)
	}
}

func TestDenyWinsAndLocksHoldOnLiveGrantsAndReload(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "dev/s1",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{
			Allow: []string{"both.example"},
			Deny:  []string{"both.example"},
		},
		Lock: LockConfig{
			Deny: []string{"locked.example", "*.locked-wild.example"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Any deny beats any allow in the same config.
	if dec := eng.Decide(Request{Host: "both.example", Port: 443}); dec.Action != ActionDeny {
		t.Fatalf("deny must beat allow: %+v", dec)
	}
	// Live Allow succeeds on unknown host.
	if err := eng.Allow("new.example"); err != nil {
		t.Fatalf("Allow(new.example): %v", err)
	}
	if dec := eng.Decide(Request{Host: "new.example", Port: 443}); dec.Action != ActionAllow {
		t.Fatalf("new.example after live Allow = %+v, want allow", dec)
	}
	// Live Deny beats live Allow.
	if err := eng.Deny("new.example"); err != nil {
		t.Fatalf("Deny(new.example): %v", err)
	}
	if dec := eng.Decide(Request{Host: "new.example", Port: 443}); dec.Action != ActionDeny {
		t.Fatalf("new.example after live Deny = %+v, want deny", dec)
	}
	// Locked host rejects live Allow with a Try: hint.
	if err := eng.Allow("locked.example"); err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("Allow(locked.example) = %v, want locked error with Try:", err)
	}
	if err := eng.Allow("sub.locked-wild.example"); err == nil {
		t.Fatal("Allow(sub.locked-wild.example) succeeded despite wildcard lock")
	}
	// Reload preserves existing locks even if the new config omits them.
	if err := eng.Reload(Config{
		Sandbox: SandboxConfig{Preset: PresetOpen},
		Network: NetworkConfig{Allow: []string{"locked.example"}},
	}); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if dec := eng.Decide(Request{Host: "locked.example", Port: 443}); dec.Action != ActionDeny {
		t.Fatalf("lock must survive Reload: %+v", dec)
	}
	if dec := eng.Decide(Request{Host: "anything.example", Port: 8443}); dec.Action != ActionAllow {
		t.Fatalf("open preset after Reload = %+v, want allow", dec)
	}
}

func TestPublicSuffixWildcardRejectedInAllow(t *testing.T) {
	for _, bad := range []string{"*.com", "*.co.uk", "*"} {
		if _, err := NewEngine(Config{Network: NetworkConfig{Allow: []string{bad}}}); err == nil {
			t.Errorf("allow %q unexpectedly accepted", bad)
		}
	}
	// Wildcard on a registrable domain is accepted.
	if _, err := NewEngine(Config{Network: NetworkConfig{Allow: []string{"*.example.com"}}}); err != nil {
		t.Errorf("allow *.example.com failed: %v", err)
	}
}

func TestExplicitIPAndShortCIDRGrants(t *testing.T) {
	eng, err := NewEngine(Config{
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Allow: []string{"10/8:5432", "[2001:db8::1]:8443"},
			Deny:  []string{"10/24:5432"},
		},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	allowedIP := netip.AddrFrom4([4]byte{10, 1, 2, 3})
	deniedIP := netip.AddrFrom4([4]byte{10, 0, 0, 5})
	v6IP := netip.MustParseAddr("2001:db8::1")

	if !eng.AllowExplicitIP(allowedIP, 5432) {
		t.Errorf("AllowExplicitIP(%s, 5432) = false, want true", allowedIP)
	}
	if eng.AllowExplicitIP(allowedIP, 443) {
		t.Errorf("AllowExplicitIP(%s, 443) = true, want false (wrong port)", allowedIP)
	}
	if eng.AllowExplicitIP(deniedIP, 5432) {
		t.Errorf("AllowExplicitIP(%s, 5432) = true, want false (deny wins)", deniedIP)
	}
	if !eng.AllowExplicitIP(v6IP, 8443) {
		t.Errorf("AllowExplicitIP(%s, 8443) = false, want true", v6IP)
	}
}

func TestEngineConcurrentAccess(t *testing.T) {
	eng, err := NewEngine(Config{Sandbox: SandboxConfig{Preset: PresetBalanced}})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				_ = eng.Decide(Request{Host: "registry.npmjs.org", Port: 443})
				_ = eng.DecideDNS("example.com")
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 20 {
			_ = eng.Allow("extra.example")
			_ = eng.Deny("blocked.example")
		}
	}()
	wg.Wait()
}

func TestDefaultPolicyAllowsPackageRegistriesAndValidatesPackageFields(t *testing.T) {
	// Decision 0060: empty preset defaults to open with network.lan = true.
	defEng, err := NewEngine(Config{Session: "devbox/pkg"})
	if err != nil {
		t.Fatalf("NewEngine(default): %v", err)
	}
	if defEng.Preset() != PresetOpen || !defEng.LAN() || !defEng.AllowsLAN() {
		t.Fatalf("default policy = preset:%s lan:%v allowsLAN:%v, want open/true/true", defEng.Preset(), defEng.LAN(), defEng.AllowsLAN())
	}
	if dec := defEng.Decide(Request{Host: "example.com", Port: 443}); dec.Action != ActionAllow || dec.Rule != "preset:open" {
		t.Errorf("default open policy denied example.com:443: %+v", dec)
	}
	if dec := defEng.Decide(Request{Host: "api.anthropic.com", Port: 443}); dec.Action != ActionDeny || dec.Rule != "gateway:api.anthropic.com" {
		t.Errorf("default open policy must still refuse direct model host api.anthropic.com: %+v", dec)
	}

	// Explicit balanced preset restricts to agent hosts, package registries and code hosts on 443.
	eng, err := NewEngine(Config{Session: "devbox/pkg", Sandbox: SandboxConfig{Preset: PresetBalanced}})
	if err != nil {
		t.Fatalf("NewEngine(balanced): %v", err)
	}
	if eng.AllowsLAN() {
		t.Error("balanced preset must not allow LAN by default")
	}
	for _, host := range []string{
		"registry.npmjs.org",
		"pypi.org",
		"files.pythonhosted.org",
		"proxy.golang.org",
		"sum.golang.org",
		"crates.io",
		"index.crates.io",
		"static.crates.io",
	} {
		if dec := eng.Decide(Request{Host: host, Port: 443}); dec.Action != ActionAllow {
			t.Errorf("balanced policy denied %s:443: %+v", host, dec)
		}
		if dec := eng.Decide(Request{Host: host, Port: 80}); dec.Action != ActionDeny {
			t.Errorf("balanced policy allowed %s:80: %+v", host, dec)
		}
	}
	if dec := eng.Decide(Request{Host: "evil.example", Port: 443}); dec.Action != ActionDeny {
		t.Errorf("balanced policy allowed evil.example:443: %+v", dec)
	}

	validTOML := `
[sandbox]
preset = "balanced"
package_managers = "strict"

[network]
min_release_age = "7d"
`
	cfg, err := ParsePolicy([]byte(validTOML))
	if err != nil {
		t.Fatalf("ParsePolicy(valid package fields): %v", err)
	}
	if _, err := NewEngine(cfg); err != nil {
		t.Fatalf("NewEngine(valid package fields): %v", err)
	}
	if _, err := NewEngine(Config{Sandbox: SandboxConfig{PackageManagers: "on"}}); err == nil {
		t.Error("expected error for invalid sandbox.package_managers")
	}
	if _, err := NewEngine(Config{Network: NetworkConfig{MinReleaseAge: "90m"}}); err == nil {
		t.Error("expected error for invalid network.min_release_age")
	}
}

func TestStricterWildcardPublicAndPrivateSuffixes(t *testing.T) {
	// P2.7 acceptance: *.vercel.app is refused, and app.vercel.app passes.
	refused := []string{
		"*.vercel.app",
		"*.github.io",
		"*.herokuapp.com",
		"*.s3.amazonaws.com",
		"*.pages.dev",
		"*.netlify.app",
		"*.run.app",
		"*.compute.amazonaws.com",
		"*.r.appspot.com",
		"GET *.vercel.app/v1/*",
		"*.co.uk",
		"*.com",
	}
	for _, pat := range refused {
		if _, err := NewEngine(Config{Network: NetworkConfig{Allow: []string{pat}}}); err == nil || !strings.Contains(err.Error(), "Try:") {
			t.Errorf("Allow %q = %v, want error with Try: hint", pat, err)
		}
		eng, err := NewEngine(Config{})
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.Allow(pat); err == nil || !strings.Contains(err.Error(), "Try:") {
			t.Errorf("live Allow(%q) = %v, want error with Try: hint", pat, err)
		}
		// Denying a broad shared suffix stays allowed (narrowing is always safe).
		if _, err := NewEngine(Config{Network: NetworkConfig{Deny: []string{pat}}}); err != nil {
			t.Errorf("Deny %q = %v, want nil", pat, err)
		}
	}

	// Specific hosts and subdomains of specific hosts on shared suffixes pass.
	eng, err := NewEngine(Config{
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{
			Allow: []string{"app.vercel.app", "*.app.vercel.app", "docs.github.io"},
		},
	})
	if err != nil {
		t.Fatalf("NewEngine(specific shared-suffix hosts): %v", err)
	}
	for _, host := range []string{"app.vercel.app", "preview.app.vercel.app", "docs.github.io"} {
		if dec := eng.Decide(Request{Host: host, Port: 443}); dec.Action != ActionAllow {
			t.Errorf("Decide(%s) = %+v, want allow", host, dec)
		}
	}
	if dec := eng.Decide(Request{Host: "other.vercel.app", Port: 443}); dec.Action != ActionDeny {
		t.Errorf("Decide(other.vercel.app) = %+v, want deny", dec)
	}
}

func TestConsumeOnceRechecksConcurrentDeny(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "s/once-deny",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownDeny},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if err := eng.AllowOnce("example.com:443", 1); err != nil {
		t.Fatalf("AllowOnce host: %v", err)
	}
	if err := eng.AllowOnce("GET example.com/ok", 1); err != nil {
		t.Fatalf("AllowOnce scoped: %v", err)
	}
	if err := eng.Deny("example.com"); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	if _, _, ok := eng.consumeOnce("example.com", 443); ok {
		t.Fatal("consumeOnce succeeded after concurrent host Deny")
	}
	if _, ok := eng.peekScopedOnceMatch("example.com", 443); ok {
		t.Fatal("peekScopedOnceMatch succeeded after concurrent host Deny")
	}
	if _, _, ok := eng.consumeScopedOnceHTTP("example.com", 443, "GET", "/ok"); ok {
		t.Fatal("consumeScopedOnceHTTP succeeded after concurrent host Deny")
	}
	if dec, ok := eng.decideHTTPOnceForUnallowedHost("example.com", 443, "GET", "/ok", ModeHTTP); ok && dec.Action == ActionAllow {
		t.Fatalf("decideHTTPOnceForUnallowedHost allowed after Deny: %+v", dec)
	}

	// Also verify HTTP-scoped Deny blocks unscoped host --once on that endpoint.
	eng2, err := NewEngine(Config{
		Session: "s/once-http-deny",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownDeny},
	})
	if err != nil {
		t.Fatalf("NewEngine2: %v", err)
	}
	if err := eng2.AllowOnce("scoped.example:80", 1); err != nil {
		t.Fatalf("AllowOnce: %v", err)
	}
	if err := eng2.Deny("POST scoped.example:80/secret"); err != nil {
		t.Fatalf("Deny scoped: %v", err)
	}
	if dec, ok := eng2.decideHTTPOnceForUnallowedHost("scoped.example", 80, "POST", "/secret", ModeHTTP); !ok || dec.Action != ActionDeny {
		t.Fatalf("decideHTTPOnceForUnallowedHost(POST /secret) = (%+v, %v), want deny", dec, ok)
	}
}

func TestOnceExplicitPrivateIPAllowedThroughDialerAndHold(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("lan-ok"))
	}))
	defer upstream.Close()
	upAddr := upstream.Listener.Addr().String()

	t.Run("direct_once_grant", func(t *testing.T) {
		lanAddr := netip.AddrFrom4([4]byte{192, 168, 1, 50})
		lanTarget := net.JoinHostPort(lanAddr.String(), "8080")
		lanURL := "http://" + lanTarget + "/health"
		eng, err := NewEngine(Config{
			Session: "s/lan-once",
			Sandbox: SandboxConfig{Preset: PresetBalanced},
			Network: NetworkConfig{Unknown: UnknownDeny},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		if err := eng.AllowOnce(lanTarget, 1); err != nil {
			t.Fatalf("AllowOnce private IP: %v", err)
		}
		if !eng.AllowExplicitIP(lanAddr, 8080) {
			t.Fatal("AllowExplicitIP returned false for active --once private IP")
		}
		ap, err := NewAddressPolicyWithHosts(nil)
		if err != nil {
			t.Fatalf("NewAddressPolicyWithHosts: %v", err)
		}
		dialer := NewSafeDialer(ap, eng)
		dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upAddr)
		}
		srv, err := NewServer(ServerOptions{Engine: eng, Addrs: ap, Dialer: dialer})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		defer srv.Close()

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, lanURL, nil)
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "lan-ok" {
			t.Fatalf("first request = %d %q, want 200 lan-ok", rec.Code, rec.Body.String())
		}
		// One-shot grant is now spent; second request must be refused.
		rec2 := httptest.NewRecorder()
		srv.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, lanURL, nil))
		if rec2.Code != http.StatusForbidden {
			t.Fatalf("second request = %d %q, want 403", rec2.Code, rec2.Body.String())
		}
	})

	t.Run("hold_answer_once", func(t *testing.T) {
		lanAddr := netip.AddrFrom4([4]byte{192, 168, 1, 51})
		lanURL := "http://" + net.JoinHostPort(lanAddr.String(), "8080") + "/ping"
		eng, err := NewEngine(Config{
			Session: "s/lan-hold-once",
			Sandbox: SandboxConfig{Preset: PresetBalanced},
			Network: NetworkConfig{Unknown: UnknownAsk, Hold: "5s"},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		ap, err := NewAddressPolicyWithHosts(nil)
		if err != nil {
			t.Fatalf("NewAddressPolicyWithHosts: %v", err)
		}
		dialer := NewSafeDialer(ap, eng)
		dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upAddr)
		}
		holdReady := make(chan string, 1)
		holds := NewHoldManager(eng, HoldOptions{
			OnChange: func(ev HoldStateEvent) {
				if len(ev.Held) > 0 {
					select {
					case holdReady <- ev.Held[0].ID:
					default:
					}
				}
			},
		})
		srv, err := NewServer(ServerOptions{Engine: eng, Addrs: ap, Dialer: dialer, Holds: holds})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		defer srv.Close()

		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, lanURL, nil))
			done <- rec
		}()
		select {
		case hid := <-holdReady:
			if err := holds.AnswerOnce(hid); err != nil {
				t.Fatalf("AnswerOnce(%s): %v", hid, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for held private IP request")
		}
		select {
		case rec := <-done:
			if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "lan-ok" {
				t.Fatalf("held private IP request = %d %q, want 200 lan-ok", rec.Code, rec.Body.String())
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for held private IP response")
		}
	})
}

func TestDecideGatewayScopedDenyAndFlowRevalidation(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "s/gw-scoped",
		Agent:   "claude",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{
			Deny: []string{"DELETE api.anthropic.com/v1/files/*"},
		},
		Lock: LockConfig{
			Deny: []string{"POST api.openai.com/v1/batches"},
		},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if dec := eng.DecideGateway("api.anthropic.com", 443, "", ""); dec.Action != ActionAllow {
		t.Fatalf("whole-host DecideGateway = %+v, want allow", dec)
	}
	if dec := eng.DecideGateway("api.anthropic.com", 443, http.MethodPost, "/v1/messages"); dec.Action != ActionAllow {
		t.Fatalf("POST /v1/messages DecideGateway = %+v, want allow", dec)
	}
	if dec := eng.DecideGateway("api.anthropic.com", 443, http.MethodDelete, "/v1/files/f_123"); dec.Action != ActionDeny {
		t.Fatalf("DELETE /v1/files/f_123 DecideGateway = %+v, want deny", dec)
	}
	if dec := eng.DecideGateway("api.openai.com", 443, http.MethodPost, "/v1/responses"); dec.Action != ActionAllow {
		t.Fatalf("POST /v1/responses DecideGateway = %+v, want allow", dec)
	}
	if dec := eng.DecideGateway("api.openai.com", 443, http.MethodPost, "/v1/batches"); dec.Action != ActionDeny || !strings.HasPrefix(dec.Rule, "lock:") {
		t.Fatalf("POST /v1/batches DecideGateway = %+v, want lock deny", dec)
	}
	// Active gateway flows must evict only when their method/path matches.
	if shouldEvictFlow(eng, nil, nil, &activeFlow{kind: flowGateway, host: "api.anthropic.com", port: 443, method: http.MethodPost, path: "/v1/messages"}) {
		t.Fatal("shouldEvictFlow evicted unaffected POST /v1/messages gateway flow")
	}
	if !shouldEvictFlow(eng, nil, nil, &activeFlow{kind: flowGateway, host: "api.anthropic.com", port: 443, method: http.MethodDelete, path: "/v1/files/f_123"}) {
		t.Fatal("shouldEvictFlow failed to evict denied DELETE /v1/files/f_123 gateway flow")
	}
}

func TestRuleIDAndRemoveRulePreservePathCase(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "s/case-rules",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownDeny},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if err := eng.Allow("GET example.com/Report"); err != nil {
		t.Fatalf("Allow /Report: %v", err)
	}
	if err := eng.Allow("GET example.com/report"); err != nil {
		t.Fatalf("Allow /report: %v", err)
	}

	wantUpper := grant.RuleID(api.LayerSession, "", "allow", string(api.DoorNet), "GET example.com/Report", "")
	wantLower := grant.RuleID(api.LayerSession, "", "allow", string(api.DoorNet), "GET example.com/report", "")
	if wantUpper == wantLower {
		t.Fatal("expected distinct grant.RuleID for /Report and /report")
	}

	ids := map[string]string{}
	for _, r := range eng.SnapshotRules() {
		if r.Layer == "session" && r.Action == "allow" {
			ids[r.Target] = r.ID
		}
	}
	if ids["GET example.com/Report"] != wantUpper {
		t.Fatalf("SnapshotRules ID for /Report = %q, want %q", ids["GET example.com/Report"], wantUpper)
	}
	if ids["GET example.com/report"] != wantLower {
		t.Fatalf("SnapshotRules ID for /report = %q, want %q", ids["GET example.com/report"], wantLower)
	}

	removed, err := eng.RemoveRule("GET example.com/report")
	if err != nil || !removed {
		t.Fatalf("RemoveRule(/report) = (%v, %v), want (true, nil)", removed, err)
	}
	if dec := eng.DecideHTTP(Request{Host: "example.com", Port: 443, Method: http.MethodGet, Path: "/Report"}); dec.Action != ActionAllow {
		t.Fatalf("DecideHTTP(/Report) after removing /report = %+v, want allow", dec)
	}
	if dec := eng.DecideHTTP(Request{Host: "example.com", Port: 443, Method: http.MethodGet, Path: "/report"}); dec.Action != ActionDeny {
		t.Fatalf("DecideHTTP(/report) after removing /report = %+v, want deny", dec)
	}
	// Method and host casing are still normalised when removing.
	removed2, err := eng.RemoveRule("get EXAMPLE.COM/Report")
	if err != nil || !removed2 {
		t.Fatalf("RemoveRule(get EXAMPLE.COM/Report) = (%v, %v), want (true, nil)", removed2, err)
	}

	// Collision-extended displayed rule IDs remove only their matching rule.
	if err := eng.Deny("deny-3860.example.com"); err != nil {
		t.Fatalf("Deny(deny-3860.example.com): %v", err)
	}
	if removed, err := eng.RemoveRule("gayzlhiw"); err != nil || removed {
		t.Fatalf("RemoveRule(sibling extended ID gayzlhiw) = (%v, %v), want (false, nil)", removed, err)
	}
	if removed, err := eng.RemoveRule("gayzlhiq"); err != nil || !removed {
		t.Fatalf("RemoveRule(extended ID gayzlhiq) = (%v, %v), want (true, nil)", removed, err)
	}

	// Ambiguous 7-char prefixes across colliding removable session rules must
	// not remove either rule, while each 8-char extended ID removes only its own.
	const (
		collidingA = "s-34982.example.com"
		collidingB = "s-47427.example.com"
	)
	fullA := ruleFullID("session", "allow", collidingA)
	fullB := ruleFullID("session", "allow", collidingB)
	if fullA[:7] != fullB[:7] || fullA[:8] == fullB[:8] {
		t.Fatalf("expected colliding 7-char / distinct 8-char IDs, got %q and %q", fullA, fullB)
	}
	if err := eng.Allow(collidingA); err != nil {
		t.Fatalf("Allow(%s): %v", collidingA, err)
	}
	if err := eng.Allow(collidingB); err != nil {
		t.Fatalf("Allow(%s): %v", collidingB, err)
	}
	if removed, err := eng.RemoveRule(fullA[:7]); err != nil || removed {
		t.Fatalf("RemoveRule(ambiguous short ID %s) = (%v, %v), want (false, nil)", fullA[:7], removed, err)
	}
	if dec := eng.Decide(Request{Host: collidingA, Port: 443}); dec.Action != ActionAllow {
		t.Fatalf("Decide(%s) after ambiguous RemoveRule = %+v, want allow", collidingA, dec)
	}
	if dec := eng.Decide(Request{Host: collidingB, Port: 443}); dec.Action != ActionAllow {
		t.Fatalf("Decide(%s) after ambiguous RemoveRule = %+v, want allow", collidingB, dec)
	}
	if removed, err := eng.RemoveRule(fullA[:8]); err != nil || !removed {
		t.Fatalf("RemoveRule(extended ID %s) = (%v, %v), want (true, nil)", fullA[:8], removed, err)
	}
	if dec := eng.Decide(Request{Host: collidingA, Port: 443}); dec.Action != ActionDeny {
		t.Fatalf("Decide(%s) after removing %s = %+v, want deny", collidingA, fullA[:8], dec)
	}
	if dec := eng.Decide(Request{Host: collidingB, Port: 443}); dec.Action != ActionAllow {
		t.Fatalf("Decide(%s) after removing %s = %+v, want allow", collidingB, fullA[:8], dec)
	}
	if removed, err := eng.RemoveRule(fullB[:8]); err != nil || !removed {
		t.Fatalf("RemoveRule(extended ID %s) = (%v, %v), want (true, nil)", fullB[:8], removed, err)
	}
	if dec := eng.Decide(Request{Host: collidingB, Port: 443}); dec.Action != ActionDeny {
		t.Fatalf("Decide(%s) after removing %s = %+v, want deny", collidingB, fullB[:8], dec)
	}
}

func TestCheckTargetHTTPParityWithDecideHTTP(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "s/check-http",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{Unknown: UnknownDeny},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	cases := []struct {
		target     string
		host       string
		method     string
		path       string
		wantAction string
		wantRule   string
	}{
		{"POST api.github.com/user/repos", "api.github.com", http.MethodPost, "/user/repos", "deny", "service:github"},
		{"PUT registry.npmjs.org/foo", "registry.npmjs.org", http.MethodPut, "/foo", "deny", "class:registry"},
		{"GET registry.npmjs.org/foo", "registry.npmjs.org", http.MethodGet, "/foo", "allow", ""},
	}
	for _, tc := range cases {
		dec := eng.DecideHTTP(Request{Host: tc.host, Port: 443, Method: tc.method, Path: tc.path})
		chk := eng.CheckTarget("net", tc.target, "", nil, false)
		if chk.Action != tc.wantAction || string(dec.Action) != tc.wantAction {
			t.Fatalf("%s: CheckTarget=%+v DecideHTTP=%+v, want action %q", tc.target, chk, dec, tc.wantAction)
		}
		if tc.wantRule != "" && chk.Rule != tc.wantRule {
			t.Fatalf("%s: CheckTarget rule = %q, want %q", tc.target, chk.Rule, tc.wantRule)
		}
	}

	// Explicit scoped --once lifts the static service deny in CheckTarget without consuming it.
	if err := eng.AllowOnce("POST api.github.com/user/repos", 1); err != nil {
		t.Fatalf("AllowOnce: %v", err)
	}
	chk := eng.CheckTarget("net", "POST api.github.com/user/repos", "", nil, false)
	if chk.Action != "allow" {
		t.Fatalf("CheckTarget with scoped --once = %+v, want allow", chk)
	}
	onceRemaining := 0
	for _, r := range eng.SnapshotRules() {
		if r.Once > 0 && r.Target == "POST api.github.com/user/repos" {
			onceRemaining = r.Once
		}
	}
	if onceRemaining != 1 {
		t.Fatalf("CheckTarget consumed --once grant: remaining = %d, want 1", onceRemaining)
	}

	// Scoped host allow on locked preset makes unmatched method/path report method_path.
	engLocked, err := NewEngine(Config{
		Session: "s/check-http-locked",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownAsk, Allow: []string{"GET example.com/a"}},
	})
	if err != nil {
		t.Fatalf("NewEngine locked: %v", err)
	}
	chkMP := engLocked.CheckTarget("net", "POST example.com/b", "", nil, false)
	if chkMP.Action != "deny" || chkMP.Rule != "method_path" {
		t.Fatalf("CheckTarget unmatched scoped path = %+v, want deny/method_path", chkMP)
	}
}

func TestReloadWithGrantsIsAtomicOnGrantError(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "s/atomic-reload",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownDeny},
		Lock:    LockConfig{Deny: []string{"locked.example"}},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	future := time.Now().Add(time.Hour)
	past := time.Now().Add(-time.Minute)

	// Attempting to relax to PresetOpen alongside a locked timed grant must fail
	// without installing either the relaxed policy or the earlier valid grant.
	err = eng.ReloadWithGrants(
		Config{
			Session: "s/atomic-reload",
			Sandbox: SandboxConfig{Preset: PresetOpen},
			Network: NetworkConfig{Unknown: UnknownAllow},
		},
		[]TargetArgs{
			{Target: "timed.example", ExpiresAt: &future},
			{Target: "locked.example", ExpiresAt: &future},
		},
	)
	if !errors.Is(err, ErrPolicyLocked) {
		t.Fatalf("ReloadWithGrants(locked grant) err = %v, want ErrPolicyLocked", err)
	}
	if dec := eng.Decide(Request{Host: "random.example", Port: 443}); dec.Action != ActionDeny {
		t.Fatalf("relaxed policy leaked on failed ReloadWithGrants: random.example = %+v, want deny", dec)
	}
	if dec := eng.Decide(Request{Host: "timed.example", Port: 443}); dec.Action != ActionDeny {
		t.Fatalf("partial timed grant leaked on failed ReloadWithGrants: timed.example = %+v, want deny", dec)
	}

	// Valid reload with active + already-expired timed grants installs only the
	// active grant atomically and arms expiry tracking.
	err = eng.ReloadWithGrants(
		Config{
			Session: "s/atomic-reload",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Unknown: UnknownDeny},
		},
		[]TargetArgs{
			{Target: "timed.example", ExpiresAt: &future},
			{Target: "expired.example", ExpiresAt: &past},
		},
	)
	if err != nil {
		t.Fatalf("ReloadWithGrants(valid): %v", err)
	}
	if dec := eng.Decide(Request{Host: "timed.example", Port: 443}); dec.Action != ActionAllow {
		t.Fatalf("timed.example after ReloadWithGrants = %+v, want allow", dec)
	}
	if dec := eng.Decide(Request{Host: "expired.example", Port: 443}); dec.Action != ActionDeny {
		t.Fatalf("expired.example after ReloadWithGrants = %+v, want deny", dec)
	}
	if nextExp, ok := eng.NextGrantExpiry(); !ok || !nextExp.Equal(future) {
		t.Fatalf("NextGrantExpiry = (%v, %v), want (%v, true)", nextExp, ok, future)
	}
}
