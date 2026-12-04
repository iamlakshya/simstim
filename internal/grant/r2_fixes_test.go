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

	// RuleMatchesID must match each disambiguated ID only to its own rule and
	// reject the ambiguous 7-char prefix on disambiguated rules.
	for _, r := range pol.Rules {
		if !RuleMatchesID(r, r.ID) {
			t.Fatalf("RuleMatchesID(%q, %q) = false, want true", r.Target, r.ID)
		}
		if RuleMatchesID(r, allowID) {
			t.Fatalf("RuleMatchesID(%q with disambiguated ID %q, short %q) = true, want false", r.Target, r.ID, allowID)
		}
	}
	if RuleMatchesID(pol.Rules[0], pol.Rules[1].ID) || RuleMatchesID(pol.Rules[1], pol.Rules[0].ID) {
		t.Fatalf("disambiguated IDs cross-matched: %+v", pol.Rules)
	}

	// Locked and unlocked rules sharing the same tuple must receive distinct IDs
	// and never cross-match in RuleMatchesID.
	lockedRules := NormalizeLayerRules(api.Layer{
		Kind: api.LayerAll,
		Rules: []api.Rule{
			{Action: "deny", Door: string(api.DoorNet), Target: "same.example.com", Locked: false},
			{Action: "deny", Door: string(api.DoorNet), Target: "same.example.com", Locked: true},
		},
	})
	if len(lockedRules) != 2 || lockedRules[0].ID == lockedRules[1].ID {
		t.Fatalf("locked/unlocked duplicate tuple kept identical IDs: %+v", lockedRules)
	}
	sameShortID := RuleID(api.LayerAll, "", "deny", string(api.DoorNet), "same.example.com", "")
	for _, r := range lockedRules {
		if !RuleMatchesID(r, r.ID) {
			t.Fatalf("RuleMatchesID(locked=%v, %q) = false, want true", r.Locked, r.ID)
		}
		if RuleMatchesID(r, sameShortID) {
			t.Fatalf("RuleMatchesID(locked=%v, ambiguous short %q) = true, want false", r.Locked, sameShortID)
		}
		full := FullRuleID(r)
		if r.Locked {
			full = lockedFullRuleID(r)
		}
		if !RuleMatchesID(r, full[:len(r.ID)+2]) {
			t.Fatalf("RuleMatchesID(locked=%v, extended prefix %q) = false, want true", r.Locked, full[:len(r.ID)+2])
		}
	}
	if RuleMatchesID(lockedRules[0], lockedRules[1].ID) || RuleMatchesID(lockedRules[1], lockedRules[0].ID) {
		t.Fatalf("locked/unlocked sibling IDs cross-matched: %+v", lockedRules)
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

	// Expired timed grants must be filtered before lifetime/tool merging so they
	// neither swallow active --once rules nor leak tools onto permanent rules.
	past := now.Add(-time.Minute)
	polExp, err := Merge([]api.Layer{{
		Kind: api.LayerSession,
		Rules: []api.Rule{
			{Action: "allow", Door: string(api.DoorNet), Target: "exp-before-once.example.com", ExpiresAt: &past},
			{Action: "allow", Door: string(api.DoorNet), Target: "exp-before-once.example.com", Once: true},
			{Action: "allow", Door: string(api.DoorNet), Target: "once-before-exp.example.com", Once: true},
			{Action: "allow", Door: string(api.DoorNet), Target: "once-before-exp.example.com", ExpiresAt: &past},
			{Action: "allow", Door: string(api.DoorNet), Target: "exp-tool-leak.example.com", ExpiresAt: &past, Tools: []string{"expired_tool"}},
			{Action: "allow", Door: string(api.DoorNet), Target: "exp-tool-leak.example.com"},
		},
	}}, MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("Merge expired+active: %v", err)
	}
	byTargetExp := map[string]api.Rule{}
	for _, r := range polExp.Rules {
		byTargetExp[r.Target] = r
	}
	for _, target := range []string{"exp-before-once.example.com", "once-before-exp.example.com"} {
		r, ok := byTargetExp[target]
		if !ok || !r.Once || r.ExpiresAt != nil {
			t.Errorf("%s = (%+v, ok=%v), want active Once rule", target, r, ok)
		}
	}
	if r, ok := byTargetExp["exp-tool-leak.example.com"]; !ok || len(r.Tools) != 0 {
		t.Errorf("exp-tool-leak.example.com = (%+v, ok=%v), want permanent rule without expired_tool", r, ok)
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

func TestLockdownModelToolsSkipsRepoFileAndAppliesRemovals(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	pol, err := Merge([]api.Layer{
		{
			Kind: api.LayerAll,
			Network: &api.LayerNetwork{
				ModelTools: map[string][]string{
					"api.anthropic.com": {"files", "web_search"},
					"api.openai.com":    {"web_search"},
				},
			},
		},
		{
			Kind: api.LayerRepoFile,
			Network: &api.LayerNetwork{
				ModelTools: map[string][]string{
					"api.anthropic.com": {"code_execution"},
					"untrusted.example": {"files"},
				},
			},
		},
		{
			Kind: api.LayerProfile,
			Name: "tight",
			Network: &api.LayerNetwork{
				ModelTools: map[string][]string{
					"api.anthropic.com": {"!files"},
					"api.openai.com":    {"!web_search"},
				},
			},
		},
		{
			Kind: api.LayerSession,
			Network: &api.LayerNetwork{
				ModelTools: map[string][]string{
					"api.anthropic.com": {"web_fetch"},
				},
			},
		},
		LockdownLayer(),
	}, MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("Merge with lockdown: %v", err)
	}
	if got := pol.Network.ModelTools["api.anthropic.com"]; !slices.Equal(got, []string{"web_search"}) {
		t.Fatalf("ModelTools[api.anthropic.com] = %v, want [web_search]", got)
	}
	if _, ok := pol.Network.ModelTools["api.openai.com"]; ok {
		t.Fatalf("ModelTools[api.openai.com] should be deleted after !web_search, got %v", pol.Network.ModelTools["api.openai.com"])
	}
	if _, ok := pol.Network.ModelTools["untrusted.example"]; ok {
		t.Fatalf("ModelTools leaked repo_file host untrusted.example: %+v", pol.Network.ModelTools)
	}
}

func TestPolicyFromSnapshotLockdownLayerAndPushRebuild(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	pol := PolicyFromSnapshot(api.PolicySnapshot{
		Preset:  "locked",
		Unknown: "deny",
		Rules: []api.PolicyRule{
			{ID: "g111111", Action: "deny", Door: string(api.DoorNet), Target: "blocked.example.com", Layer: "lockdown"},
			{ID: "g222222", Action: "allow", Door: string(api.DoorPush), Target: "github.com/acme/repo", Layer: "all"},
			{ID: "g333333", Action: "allow", Door: string(api.DoorNet), Target: "api.example.com", Layer: "all"},
			{ID: "g444444", Action: "deny", Door: string(api.DoorNet), Target: "evil.example.com", Layer: "lock:all"},
		},
	})
	if len(pol.Locks) != 1 || pol.Locks[0].Target != "evil.example.com" || pol.Locks[0].Layer != api.LayerAll {
		t.Fatalf("pol.Locks = %+v, want only lock:all evil.example.com", pol.Locks)
	}
	var foundLockdown bool
	for _, r := range pol.Rules {
		if r.Target == "blocked.example.com" && r.Layer == api.LayerLockdown {
			foundLockdown = true
		}
	}
	if !foundLockdown {
		t.Fatalf("lockdown rule missing or misclassified in pol.Rules: %+v", pol.Rules)
	}
	if !slices.Equal(pol.Network.Push, []string{"github.com/acme/repo"}) {
		t.Fatalf("pol.Network.Push = %v, want [github.com/acme/repo]", pol.Network.Push)
	}
	if !slices.Equal(pol.Network.Allow, []string{"api.example.com"}) {
		t.Fatalf("pol.Network.Allow = %v, want [api.example.com]", pol.Network.Allow)
	}
	if !slices.Equal(pol.Network.Deny, []string{"blocked.example.com"}) {
		t.Fatalf("pol.Network.Deny = %v, want [blocked.example.com]", pol.Network.Deny)
	}
	dec := Decide(pol, string(api.DoorNet), "github.com:443", "", now)
	if dec.Action != "allow" {
		t.Fatalf("Decide(github.com:443 via push) = %+v, want allow", dec)
	}
}

func TestDecideEvaluatesOnceRulesWithPeekOncePrecedence(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	pol, err := Merge([]api.Layer{
		{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Preset: "balanced"},
			Network: &api.LayerNetwork{Unknown: "deny"},
		},
		{
			Kind: api.LayerSession,
			Rules: []api.Rule{
				{Action: "allow", Door: string(api.DoorNet), Target: "once-only.example.com", Once: true},
				{Action: "allow", Door: string(api.DoorNet), Target: "proxy.golang.org", Once: true},
			},
		},
	}, MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}

	// Destination covered only by --once must report "allowed once".
	onceDec := Decide(pol, string(api.DoorNet), "once-only.example.com", "", now)
	if onceDec.Action != "allow" || onceDec.Reason != "allowed once" {
		t.Fatalf("Decide(once-only.example.com) = %+v, want allow with reason 'allowed once'", onceDec)
	}

	// Destination already covered by preset balanced must win via preset before --once.
	presetDec := Decide(pol, string(api.DoorNet), "proxy.golang.org", "", now)
	if presetDec.Action != "allow" || presetDec.Reason == "allowed once" {
		t.Fatalf("Decide(proxy.golang.org) = %+v, want preset allow ahead of --once", presetDec)
	}
}

func TestDiffNextStartChangesDefaultImageConsistency(t *testing.T) {
	prevCustom := &api.Policy{Sandbox: api.LayerSandbox{Image: "ghcr.io/acme/dev:1"}}
	prevEmpty := &api.Policy{}
	nextDefault := &api.Policy{Sandbox: api.LayerSandbox{Image: "default"}}

	// Custom -> default must be reported in both manifest and fallback branches.
	manifestChanges := DiffNextStartChanges(prevCustom, nextDefault, RunningWallState{
		Wall:         "microvm",
		Image:        "ghcr.io/acme/dev:1",
		FromManifest: true,
	})
	fallbackChanges := DiffNextStartChanges(prevCustom, nextDefault, RunningWallState{
		Wall:         "microvm",
		FromManifest: false,
	})
	want := []NextStartChange{{Field: "sandbox.image", OldValue: "ghcr.io/acme/dev:1", NewValue: "default"}}
	if !slices.Equal(manifestChanges, want) {
		t.Fatalf("manifest custom->default = %+v, want %+v", manifestChanges, want)
	}
	if !slices.Equal(fallbackChanges, want) {
		t.Fatalf("fallback custom->default = %+v, want %+v", fallbackChanges, want)
	}

	// Empty (implicit default) -> explicit "default" must report no change in either branch.
	if got := DiffNextStartChanges(prevEmpty, nextDefault, RunningWallState{Wall: "microvm", FromManifest: true}); len(got) != 0 {
		t.Fatalf("manifest empty->default = %+v, want none", got)
	}
	if got := DiffNextStartChanges(prevEmpty, nextDefault, RunningWallState{Wall: "microvm", FromManifest: false}); len(got) != 0 {
		t.Fatalf("fallback empty->default = %+v, want none", got)
	}
}
