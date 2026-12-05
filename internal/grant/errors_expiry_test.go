package grant

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestMergeFiltersExpiredRulesUsingOptionsNow(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Minute)
	exact := now
	future := now.Add(time.Hour)

	pol, err := Merge([]api.Layer{
		{
			Kind: api.LayerSession,
			Rules: []api.Rule{
				{Action: "allow", Door: string(api.DoorNet), Target: "expired.example.com", ExpiresAt: &past},
				{Action: "allow", Door: string(api.DoorNet), Target: "at-boundary.example.com", ExpiresAt: &exact},
				{Action: "allow", Door: string(api.DoorNet), Target: "active.example.com", ExpiresAt: &future},
				{Action: "allow", Door: string(api.DoorNet), Target: "permanent.example.com"},
			},
		},
	}, MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}

	got := map[string]bool{}
	for _, r := range pol.Rules {
		got[r.Target] = true
	}
	if got["expired.example.com"] {
		t.Errorf("expired rule remained in Policy.Rules: %+v", pol.Rules)
	}
	if got["at-boundary.example.com"] {
		t.Errorf("rule expiring at opts.Now remained in Policy.Rules: %+v", pol.Rules)
	}
	if !got["active.example.com"] || !got["permanent.example.com"] {
		t.Errorf("active or permanent rule was dropped: %+v", pol.Rules)
	}
}

func TestInvalidLockAndDenyRulesFailClosed(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	t.Run("Merge rejects unparseable locked deny target", func(t *testing.T) {
		_, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Lock: &api.Lock{Deny: []string{"bad host:99999"}}},
		}, MergeOptions{Now: now})
		if err == nil {
			t.Fatal("Merge accepted invalid locked deny target instead of failing closed")
		}
	})

	t.Run("Merge rejects unparseable net deny rule", func(t *testing.T) {
		_, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Network: &api.LayerNetwork{Deny: []string{"bad host:99999"}}},
		}, MergeOptions{Now: now})
		if err == nil {
			t.Fatal("Merge accepted invalid net deny rule instead of failing closed")
		}
	})

	t.Run("Decide fails closed on hand-built policy with unparseable lock or deny rule", func(t *testing.T) {
		pol := &api.Policy{
			Sandbox: api.LayerSandbox{Preset: "open"},
			Network: api.LayerNetwork{Unknown: "allow"},
			Locks: []api.Rule{
				{Action: "deny", Door: string(api.DoorNet), Target: "bad host:99999", Locked: true},
			},
		}
		dec := Decide(pol, string(api.DoorNet), "api.example.com", "", now)
		if dec.Action != "deny" {
			t.Fatalf("Decide with unparseable lock = %+v, want deny (fail closed)", dec)
		}

		polDeny := &api.Policy{
			Sandbox: api.LayerSandbox{Preset: "open"},
			Network: api.LayerNetwork{Unknown: "allow"},
			Rules: []api.Rule{
				{Action: "deny", Door: string(api.DoorNet), Target: "bad host:99999"},
			},
		}
		dec2 := Decide(polDeny, string(api.DoorNet), "api.example.com", "", now)
		if dec2.Action != "deny" {
			t.Fatalf("Decide with unparseable deny = %+v, want deny (fail closed)", dec2)
		}
	})
}

func TestBuiltinAddressPolicyErrorsFailClosed(t *testing.T) {
	orig := loadBuiltinAddrs
	t.Cleanup(func() { loadBuiltinAddrs = orig })
	loadBuiltinAddrs = func() (*AddressPolicy, error) {
		return nil, errors.New("simulated embedded range decode failure")
	}

	// EvaluateNet must deny closed rather than skip refused-range checks.
	res := EvaluateNet(NetPolicy{Preset: "open", Unknown: "allow"}, NetEvalOptions{
		Host: "127.0.0.1",
		Port: 80,
	})
	if res.Decision.Action != "deny" {
		t.Fatalf("EvaluateNet with failing BuiltinAddressPolicy = %+v, want deny", res.Decision)
	}

	// isPrivatePrefix must fail closed (true) rather than treat private IPs as public.
	if !isPrivatePrefix(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 32)) {
		t.Fatal("isPrivatePrefix returned false when BuiltinAddressPolicy failed, want true (fail closed)")
	}
}
