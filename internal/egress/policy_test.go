package egress

import (
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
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
		if dec := eng.DecideGateway(host, 443); dec.Action != ActionAllow || dec.Mode != ModeGateway {
			t.Errorf("DecideGateway(%s) = %+v, want allow/gateway", host, dec)
		}
	}
	// Explicit deny or lock still beats the gateway route (deny wins).
	if err := eng.Deny("api.anthropic.com"); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	if dec := eng.DecideGateway("api.anthropic.com", 443); dec.Action != ActionDeny {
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
