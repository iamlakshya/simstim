package grant

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestMergePreservesCollidingShortRuleIDs(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	allowID := RuleID(api.LayerAll, "", "allow", string(api.DoorNet), "allow-10578.example.com", "")
	denyID := RuleID(api.LayerSession, "", "deny", string(api.DoorNet), "deny-3860.example.com", "")
	if allowID != denyID {
		t.Fatalf("expected test fixture short-ID collision, got %q != %q", allowID, denyID)
	}

	pol, err := Merge([]api.Layer{
		{
			Kind: api.LayerAll,
			Network: &api.LayerNetwork{
				Allow:   []string{"allow-10578.example.com"},
				Unknown: "allow",
			},
		},
		{
			Kind: api.LayerSession,
			Network: &api.LayerNetwork{
				Deny: []string{"deny-3860.example.com"},
			},
		},
	}, MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if len(pol.Rules) != 2 {
		t.Fatalf("len(pol.Rules) = %d, want 2: %+v", len(pol.Rules), pol.Rules)
	}
	if pol.Rules[0].ID == pol.Rules[1].ID {
		t.Fatalf("colliding rules kept identical IDs: %+v", pol.Rules)
	}
	if !slices.Contains(pol.Network.Deny, "deny-3860.example.com") {
		t.Fatalf("pol.Network.Deny = %v, want deny-3860.example.com", pol.Network.Deny)
	}
	dec := Decide(pol, string(api.DoorNet), "deny-3860.example.com", "", now)
	if dec.Action != "deny" || dec.IsUnknown {
		t.Fatalf("Decide(deny-3860.example.com) = %+v, want explicit deny", dec)
	}
}

func TestDedupRuleLifetimeUpgradesAndToolUnion(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	soon := now.Add(10 * time.Minute)
	later := now.Add(1 * time.Hour)

	// Upgrading --for or --once to permanent in the same layer must keep permanent.
	pol, err := Merge([]api.Layer{{
		Kind: api.LayerSession,
		Rules: []api.Rule{
			{Action: "allow", Door: string(api.DoorNet), Target: "for-upgrade.example.com", ExpiresAt: &soon, Tools: []string{"files"}},
			{Action: "allow", Door: string(api.DoorNet), Target: "for-upgrade.example.com", Tools: []string{"web_search"}},
			{Action: "allow", Door: string(api.DoorNet), Target: "once-upgrade.example.com", Once: true},
			{Action: "allow", Door: string(api.DoorNet), Target: "once-upgrade.example.com"},
			{Action: "allow", Door: string(api.DoorNet), Target: "perm-kept.example.com"},
			{Action: "allow", Door: string(api.DoorNet), Target: "perm-kept.example.com", Once: true},
			{Action: "allow", Door: string(api.DoorNet), Target: "timed-extended.example.com", Once: true},
			{Action: "allow", Door: string(api.DoorNet), Target: "timed-extended.example.com", ExpiresAt: &soon},
			{Action: "allow", Door: string(api.DoorNet), Target: "timed-extended.example.com", ExpiresAt: &later},
		},
	}}, MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}

	byTarget := map[string]api.Rule{}
	for _, r := range pol.Rules {
		byTarget[r.Target] = r
	}
	if r := byTarget["for-upgrade.example.com"]; r.Once || r.ExpiresAt != nil || !slices.Equal(r.Tools, []string{"files", "web_search"}) {
		t.Errorf("for-upgrade rule = %+v, want permanent with tools [files web_search]", r)
	}
	if r := byTarget["once-upgrade.example.com"]; r.Once || r.ExpiresAt != nil {
		t.Errorf("once-upgrade rule = %+v, want permanent", r)
	}
	if r := byTarget["perm-kept.example.com"]; r.Once || r.ExpiresAt != nil {
		t.Errorf("perm-kept rule = %+v, want permanent", r)
	}
	if r := byTarget["timed-extended.example.com"]; r.Once || r.ExpiresAt == nil || !r.ExpiresAt.Equal(later) {
		t.Errorf("timed-extended rule = %+v, want ExpiresAt=%v", r, later)
	}
	for _, perm := range []string{"for-upgrade.example.com", "once-upgrade.example.com", "perm-kept.example.com"} {
		if !slices.Contains(pol.Network.Allow, perm) {
			t.Errorf("pol.Network.Allow = %v, missing upgraded permanent target %q", pol.Network.Allow, perm)
		}
	}
}

func TestMergeRejectsInvalidAllowRuleWithoutLocks(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, bad := range []string{"*.vercel.app", "https://api.example.com", "bad host name"} {
		_, err := Merge([]api.Layer{{
			Kind:    api.LayerAll,
			Network: &api.LayerNetwork{Allow: []string{bad}},
		}}, MergeOptions{Now: now})
		if err == nil || !strings.Contains(err.Error(), "invalid allow rule") {
			t.Errorf("Merge(allow=%q without locks) err = %v, want invalid allow rule error", bad, err)
		}
	}
}
