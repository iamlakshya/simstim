package grant

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

func boolP(v bool) *bool { return &v }
func intP(v int) *int    { return &v }

func TestMergeAndDecideSpec82Rules(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	t.Run("narrower layer overrides broader scalar values and profile comes after repo", func(t *testing.T) {
		layers := []api.Layer{
			{
				Kind:    api.LayerAll,
				Sandbox: &api.LayerSandbox{Preset: "balanced", Memory: "4G", CPUs: intP(2)},
				Network: &api.LayerNetwork{Unknown: "ask"},
			},
			{
				Kind:    api.LayerHost,
				Name:    "box",
				Sandbox: &api.LayerSandbox{Memory: "8G"},
			},
			{
				Kind:    api.LayerRepo,
				Name:    "github.com/acme/api",
				Sandbox: &api.LayerSandbox{Preset: "open", Memory: "6G"},
				Network: &api.LayerNetwork{Allow: []string{"api.stripe.com"}},
			},
			{
				Kind:    api.LayerProfile,
				Name:    "untrusted",
				Sandbox: &api.LayerSandbox{Preset: "locked", PackageManagers: "strict"},
				Network: &api.LayerNetwork{Unknown: "deny"},
			},
		}
		pol, err := Merge(layers, MergeOptions{Now: now})
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if pol.Sandbox.Preset != "locked" || pol.ValueSources["sandbox.preset"] != "profile:untrusted" {
			t.Errorf("preset = %q (%s), want locked (profile:untrusted)", pol.Sandbox.Preset, pol.ValueSources["sandbox.preset"])
		}
		if pol.Network.Unknown != "deny" || pol.ValueSources["network.unknown"] != "profile:untrusted" {
			t.Errorf("unknown = %q (%s), want deny (profile:untrusted)", pol.Network.Unknown, pol.ValueSources["network.unknown"])
		}
		if pol.Sandbox.Memory != "6G" || pol.ValueSources["sandbox.memory"] != "repo:github.com/acme/api" {
			t.Errorf("memory = %q (%s), want 6G (repo:github.com/acme/api)", pol.Sandbox.Memory, pol.ValueSources["sandbox.memory"])
		}
		dec := Decide(pol, string(api.DoorNet), "api.stripe.com", "claude", now)
		if dec.Action != "allow" || dec.Layer != "repo:github.com/acme/api" || !strings.HasPrefix(dec.RuleID, "g") {
			t.Errorf("Decide(api.stripe.com) = %+v, want allow from repo", dec)
		}
		decUnk := Decide(pol, string(api.DoorNet), "unknown.example.org", "claude", now)
		if decUnk.Action != "deny" || decUnk.Layer != "profile:untrusted" || !decUnk.IsUnknown {
			t.Errorf("Decide(unknown) = %+v, want unknown deny from profile:untrusted", decUnk)
		}
	})

	t.Run("any deny beats allow across layers per spec 8.2 rule 2 and decision 0053", func(t *testing.T) {
		layers := []api.Layer{
			{
				Kind:    api.LayerAll,
				Network: &api.LayerNetwork{Deny: []string{"evil.example.com"}},
			},
			{
				Kind:    api.LayerSession,
				Network: &api.LayerNetwork{Allow: []string{"evil.example.com", "good.example.com"}},
			},
		}
		pol, err := Merge(layers, MergeOptions{Now: now})
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		decEvil := Decide(pol, string(api.DoorNet), "evil.example.com", "", now)
		if decEvil.Action != "deny" || decEvil.Layer != "all" || decEvil.RuleID == "" {
			t.Errorf("Decide(evil.example.com) = %+v, want deny from all", decEvil)
		}
		decGood := Decide(pol, string(api.DoorNet), "good.example.com", "", now)
		if decGood.Action != "allow" || decGood.Layer != "session" {
			t.Errorf("Decide(good.example.com) = %+v, want allow from session", decGood)
		}
		tomlOut := BuildEgressTOML(pol, "s1", "")
		if !strings.Contains(tomlOut, "evil.example.com") || !strings.Contains(tomlOut, "good.example.com") {
			t.Errorf("BuildEgressTOML missing expected hosts:\n%s", tomlOut)
		}
	})

	t.Run("lock refuses narrower allow and scalar override with policy_locked", func(t *testing.T) {
		layers := []api.Layer{
			{
				Kind: api.LayerAll,
				Lock: &api.Lock{
					Network: &api.LayerNetwork{
						Deny:    []string{"pastebin.com"},
						Unknown: "deny",
					},
				},
			},
			{
				Kind:    api.LayerSession,
				Network: &api.LayerNetwork{Allow: []string{"pastebin.com"}},
			},
		}
		_, err := Merge(layers, MergeOptions{Now: now})
		ple, ok := IsPolicyLocked(err)
		if !ok {
			t.Fatalf("Merge err = %v, want *PolicyLockedError", err)
		}
		if ple.Key != "network.deny" || !strings.Contains(ple.Error(), "pastebin.com") {
			t.Errorf("PolicyLockedError = %+v, want network.deny mentioning pastebin.com", ple)
		}

		// Scalar lock override from a host lock also fails closed.
		layers2 := []api.Layer{
			{
				Kind: api.LayerHost,
				Name: "prod",
				Lock: &api.Lock{Network: &api.LayerNetwork{Unknown: "deny"}},
			},
			{
				Kind:    api.LayerProfile,
				Name:    "loose",
				Network: &api.LayerNetwork{Unknown: "allow"},
			},
		}
		_, err = Merge(layers2, MergeOptions{Now: now})
		ple, ok = IsPolicyLocked(err)
		if !ok || ple.LockLayer != "host:prod" || ple.Key != "network.unknown" {
			t.Fatalf("Merge scalar lock err = %v, want host:prod network.unknown lock error", err)
		}

		// Decide on a locked target reports lock layer.
		pol, err := Merge([]api.Layer{layers[0]}, MergeOptions{Now: now})
		if err != nil {
			t.Fatalf("Merge lock only: %v", err)
		}
		dec := Decide(pol, string(api.DoorNet), "pastebin.com", "", now)
		if dec.Action != "deny" || !dec.Locked || dec.Layer != "lock:all" {
			t.Errorf("Decide(pastebin.com) = %+v, want locked deny from lock:all", dec)
		}
	})

	t.Run("lists add up with bang negation and env merges by name", func(t *testing.T) {
		layers := []api.Layer{
			{
				Kind: api.LayerAll,
				Sandbox: &api.LayerSandbox{
					Secrets: []string{"ANTHROPIC_API_KEY", "GITHUB_TOKEN"},
					Keep:    []string{".bash_history"},
					Caches:  []string{".cache/custom"},
					Env:     map[string]string{"LOG_LEVEL": "info", "APP": "base"},
				},
			},
			{
				Kind: api.LayerRepo,
				Name: "github.com/acme/api",
				Sandbox: &api.LayerSandbox{
					Secrets: []string{"!GITHUB_TOKEN", "STRIPE_TEST_KEY"},
					Keep:    []string{".zsh_history"},
					Caches:  []string{"!.cache/custom", ".cache/api"},
					Env:     map[string]string{"LOG_LEVEL": "debug"},
				},
			},
		}
		pol, err := Merge(layers, MergeOptions{Now: now})
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if got := strings.Join(pol.Sandbox.Secrets, ","); got != "ANTHROPIC_API_KEY,STRIPE_TEST_KEY" {
			t.Errorf("secrets = %q, want ANTHROPIC_API_KEY,STRIPE_TEST_KEY", got)
		}
		if got := strings.Join(pol.Sandbox.Keep, ","); got != ".bash_history,.zsh_history" {
			t.Errorf("keep = %q, want .bash_history,.zsh_history", got)
		}
		if got := strings.Join(pol.Sandbox.Caches, ","); got != ".cache/api" {
			t.Errorf("caches = %q, want .cache/api", got)
		}
		if pol.Sandbox.Env["LOG_LEVEL"] != "debug" || pol.Sandbox.Env["APP"] != "base" {
			t.Errorf("env = %+v, want LOG_LEVEL=debug APP=base", pol.Sandbox.Env)
		}
	})

	t.Run("repo file only narrows and ignores unaccepted allows and locks", func(t *testing.T) {
		layers := []api.Layer{
			{
				Kind:    api.LayerAll,
				Sandbox: &api.LayerSandbox{Wall: "process", Preset: "balanced"},
				Network: &api.LayerNetwork{Unknown: "ask"},
			},
			{
				Kind: api.LayerRepoFile,
				Name: "." + brand.Name + "/sandbox.toml",
				Sandbox: &api.LayerSandbox{
					Wall:   "microvm", // stronger -> applies
					Preset: "open",    // looser -> ignored
				},
				Network: &api.LayerNetwork{
					Allow:   []string{"proposed.example.com", "approved.example.com"},
					Deny:    []string{"blocked.example.com"},
					Unknown: "deny", // stricter -> applies
				},
				Lock: &api.Lock{Sandbox: &api.LayerSandbox{Preset: "locked"}}, // repo_file cannot lock -> ignored
			},
		}
		pol, err := Merge(layers, MergeOptions{
			AcceptedProposals: map[string]bool{"approved.example.com": true},
			Now:               now,
		})
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if pol.Sandbox.Wall != "microvm" {
			t.Errorf("wall = %q, want microvm (raised by repo_file)", pol.Sandbox.Wall)
		}
		if pol.Sandbox.Preset != "balanced" {
			t.Errorf("preset = %q, want balanced (repo_file cannot loosen to open)", pol.Sandbox.Preset)
		}
		if pol.Network.Unknown != "deny" {
			t.Errorf("unknown = %q, want deny (tightened by repo_file)", pol.Network.Unknown)
		}
		if len(pol.Locks) != 0 || len(pol.LockedKeys) != 0 {
			t.Errorf("repo_file must never add locks, got locks=%+v keys=%+v", pol.Locks, pol.LockedKeys)
		}
		if d := Decide(pol, string(api.DoorNet), "blocked.example.com", "", now); d.Action != "deny" || !strings.HasPrefix(d.Layer, "repo_file") {
			t.Errorf("Decide(blocked) = %+v, want deny from repo_file", d)
		}
		if d := Decide(pol, string(api.DoorNet), "proposed.example.com", "", now); d.Action != "deny" || !d.IsUnknown {
			t.Errorf("Decide(unaccepted proposal) = %+v, want unknown deny", d)
		}
		if d := Decide(pol, string(api.DoorNet), "approved.example.com", "", now); d.Action != "allow" || !strings.HasPrefix(d.Layer, "repo_file") {
			t.Errorf("Decide(accepted proposal) = %+v, want allow from repo_file", d)
		}

		// repo_file can disable LAN access (lan = false), never enable it (lan = true).
		lanFalse, lanTrue := false, true
		polOff, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Network: &api.LayerNetwork{LAN: &lanTrue}},
			{Kind: api.LayerRepoFile, Name: "." + brand.Name + "/sandbox.toml", Network: &api.LayerNetwork{LAN: &lanFalse}},
		}, MergeOptions{Now: now})
		if err != nil {
			t.Fatalf("Merge lan=false: %v", err)
		}
		if polOff.Network.LAN == nil || *polOff.Network.LAN {
			t.Errorf("repo_file lan=false did not narrow LAN: %v", polOff.Network.LAN)
		}
		polKeepOff, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Network: &api.LayerNetwork{LAN: &lanFalse}},
			{Kind: api.LayerRepoFile, Name: "." + brand.Name + "/sandbox.toml", Network: &api.LayerNetwork{LAN: &lanTrue}},
		}, MergeOptions{Now: now})
		if err != nil {
			t.Fatalf("Merge lan=true: %v", err)
		}
		if polKeepOff.Network.LAN == nil || *polKeepOff.Network.LAN {
			t.Errorf("repo_file lan=true unexpectedly loosened LAN: %v", polKeepOff.Network.LAN)
		}
	})

	t.Run("config wall below host floor raises to floor with Q90 notice", func(t *testing.T) {
		pol, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Sandbox: &api.LayerSandbox{Wall: "process"}},
		}, MergeOptions{Floor: "microvm", Now: now})
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if pol.Sandbox.Wall != "microvm" || !strings.Contains(pol.WallNotice, "below the host's floor microvm") {
			t.Errorf("wall=%q notice=%q, want microvm + Q90 notice", pol.Sandbox.Wall, pol.WallNotice)
		}
	})
}

func TestDeterministicRuleIDAndLayersHash(t *testing.T) {
	id1 := RuleID(api.LayerRepo, "github.com/acme/api", "allow", string(api.DoorNet), "api.example.com", "")
	id2 := RuleID(api.LayerRepo, "github.com/acme/api", "allow", string(api.DoorNet), "api.example.com", "")
	if id1 != id2 {
		t.Fatalf("RuleID not deterministic: %q != %q", id1, id2)
	}
	if len(id1) != 7 || id1[0] != 'g' {
		t.Fatalf("RuleID format = %q, want g + 6 lowercase base32 chars", id1)
	}

	l1 := []api.Layer{
		{Kind: api.LayerRepo, Name: "github.com/acme/api", Network: &api.LayerNetwork{Allow: []string{"b.example.com", "a.example.com", "a.example.com"}}},
	}
	l2 := []api.Layer{
		{Kind: api.LayerRepo, Name: "github.com/acme/api", Network: &api.LayerNetwork{Allow: []string{"a.example.com", "b.example.com"}}},
		{Kind: api.LayerSession, Network: &api.LayerNetwork{Allow: []string{"session-only.example.com"}}},
	}
	if h1, h2 := LayersHash(l1), LayersHash(l2); h1 != h2 {
		t.Fatalf("LayersHash changed across duplicate/order/session layer: %s vs %s", h1, h2)
	}
}

func TestCheckHostAndRFC1918GrantGate(t *testing.T) {
	lanTarget := netip.AddrFrom4([4]byte{192, 168, 10, 25}).String() + ":5432"
	res, err := CheckHost(lanTarget, false, false)
	if err != nil {
		t.Fatalf("CheckHost(RFC1918): %v", err)
	}
	if !res.IsIP || !res.Private || res.Port != 5432 {
		t.Fatalf("CheckHost(RFC1918) = %+v, want IsIP=true Private=true Port=5432", res)
	}
	if err := CheckHostGrantGate(res, true); err != nil {
		t.Fatalf("CheckHostGrantGate(own host) = %v, want nil", err)
	}
	if err := CheckHostGrantGate(res, false); err == nil {
		t.Fatal("CheckHostGrantGate(untrusted host) = nil, want grant_refused")
	} else if te, ok := IsTargetError(err); !ok || te.Code != "grant_refused" {
		t.Fatalf("CheckHostGrantGate err = %v, want TargetError code grant_refused", err)
	}

	if _, err := CheckHost("*.vercel.app", false, false); err == nil {
		t.Fatal("expected grant_wildcard for *.vercel.app")
	} else if te, ok := IsTargetError(err); !ok || te.Code != "grant_wildcard" {
		t.Fatalf("wildcard err = %v, want grant_wildcard", err)
	}

	if _, err := CheckHost("münchen.example", false, false); err == nil {
		t.Fatal("expected grant_idn for non-ASCII host without --idn")
	} else if te, ok := IsTargetError(err); !ok || te.Code != "grant_idn" || !strings.Contains(te.Message, "xn--") {
		t.Fatalf("IDN err = %v, want grant_idn with punycode", err)
	}
	if _, err := CheckHost("münchen.example", false, true); err != nil {
		t.Fatalf("CheckHost with --idn failed: %v", err)
	}

	// boolP sanity check (unused helper guard).
	if !*boolP(true) {
		t.Fatal("boolP failed")
	}
}

func TestMergeTopLevelLockDenyAndConflictingHostLock(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	t.Run("top-level [lock] deny and [host.lock] deny are enforced", func(t *testing.T) {
		layers := []api.Layer{
			{
				Kind: api.LayerAll,
				Lock: &api.Lock{Deny: []string{"top-locked.example"}},
			},
			{
				Kind: api.LayerHost,
				Name: "box",
				Lock: &api.Lock{Deny: []string{"host-locked.example"}},
			},
		}
		pol, err := Merge(layers, MergeOptions{Now: now})
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		for _, target := range []string{"top-locked.example", "host-locked.example"} {
			dec := Decide(pol, string(api.DoorNet), target, "", now)
			if dec.Action != "deny" || !dec.Locked {
				t.Errorf("Decide(%s) = %+v, want locked deny", target, dec)
			}
			tomlOut := BuildEgressTOML(pol, "s1", "")
			if !strings.Contains(tomlOut, target) {
				t.Errorf("BuildEgressTOML missing locked target %s:\n%s", target, tomlOut)
			}
		}

		// Narrower allow against either [lock] deny or [host.lock] deny fails with policy_locked.
		for _, target := range []string{"top-locked.example", "host-locked.example"} {
			withAllow := append(append([]api.Layer(nil), layers...), api.Layer{
				Kind:    api.LayerSession,
				Network: &api.LayerNetwork{Allow: []string{target}},
			})
			_, err := Merge(withAllow, MergeOptions{Now: now})
			ple, ok := IsPolicyLocked(err)
			if !ok || ple.Key != "network.deny" {
				t.Errorf("allow %s err = %v, want *PolicyLockedError(network.deny)", target, err)
			}
		}
	})

	t.Run("conflicting [host.lock] fails with policy_locked instead of weakening [lock]", func(t *testing.T) {
		cases := []struct {
			name    string
			allLock *api.Lock
			hstLock *api.Lock
			wantKey string
		}{
			{
				name:    "network.unknown",
				allLock: &api.Lock{Network: &api.LayerNetwork{Unknown: "deny"}},
				hstLock: &api.Lock{Network: &api.LayerNetwork{Unknown: "allow"}},
				wantKey: "network.unknown",
			},
			{
				name:    "sandbox.preset",
				allLock: &api.Lock{Sandbox: &api.LayerSandbox{Preset: "locked"}},
				hstLock: &api.Lock{Sandbox: &api.LayerSandbox{Preset: "open"}},
				wantKey: "sandbox.preset",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := Merge([]api.Layer{
					{Kind: api.LayerAll, Lock: tc.allLock},
					{Kind: api.LayerHost, Name: "box", Lock: tc.hstLock},
				}, MergeOptions{Now: now})
				ple, ok := IsPolicyLocked(err)
				if !ok || ple.LockLayer != "all" || ple.Key != tc.wantKey {
					t.Fatalf("Merge conflicting host lock err = %v, want PolicyLockedError(all, %s)", err, tc.wantKey)
				}
			})
		}
	})
}

func TestBuildEgressTOMLPreservesClassifyAndClassifierTable(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	pol, err := Merge([]api.Layer{
		{
			Kind:    api.LayerAll,
			Network: &api.LayerNetwork{Unknown: "classify"},
			Classifier: &api.LayerClassifier{
				Judge:      "model",
				Endpoint:   "http://127.0.0.1:11434/v1",
				Model:      "qwen2.5:3b",
				Key:        "JUDGE_KEY",
				Unsure:     "deny",
				MaxScope:   "once",
				Timeout:    "6s",
				Rate:       intP(12),
				RDAP:       boolP(true),
				Popularity: "off",
			},
		},
	}, MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	out := BuildEgressTOML(pol, "s1", "claude")
	if !strings.Contains(out, "[classifier]") {
		t.Fatalf("BuildEgressTOML missing [classifier] table:\n%s", out)
	}
	var got struct {
		Session    string               `toml:"session"`
		Agent      string               `toml:"agent"`
		Sandbox    egressTOMLSandbox    `toml:"sandbox"`
		Network    egressTOMLNetwork    `toml:"network"`
		Classifier api.ClassifierConfig `toml:"classifier"`
	}
	dec := toml.NewDecoder(bytes.NewReader([]byte(out)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("strict TOML decode failed: %v\n%s", err, out)
	}
	if got.Network.Unknown != "classify" {
		t.Errorf("network.unknown = %q, want classify", got.Network.Unknown)
	}
	cl := got.Classifier
	if cl.Judge != "model" || cl.Endpoint != "http://127.0.0.1:11434/v1" ||
		cl.Model != "qwen2.5:3b" || cl.Key != "JUDGE_KEY" ||
		cl.Unsure != "deny" || cl.MaxScope != "once" ||
		cl.Timeout != "6s" || cl.Rate != 12 ||
		cl.RDAP == nil || !*cl.RDAP || cl.Popularity != "off" {
		t.Errorf("decoded classifier = %+v, want all fields preserved:\n%s", cl, out)
	}
}
