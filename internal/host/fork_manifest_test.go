package host

import (
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestMergeLiveSessionRulesPropagatesErrorsAndDeduplicatesCanonicalFields(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	future := now.Add(time.Hour)

	base := []api.Layer{
		{
			Kind:    api.LayerProfile,
			Name:    "strict",
			Sandbox: &api.LayerSandbox{Preset: "locked"},
		},
		{
			Kind: api.LayerSession,
			Rules: []api.Rule{
				{
					Action:    "allow",
					Door:      string(api.DoorNet),
					Target:    "timed.example",
					Mode:      "for=1h",
					Layer:     api.LayerSession,
					ExpiresAt: &future,
				},
				{
					Action: "allow",
					Door:   string(api.DoorNet),
					Target: "api.anthropic.com",
					Mode:   "custom-mode",
					Layer:  api.LayerSession,
					Tools:  []string{"web_search", "code_execution"},
				},
			},
		},
	}

	// 1. Live rules matching existing timed or tool-scoped rules (with different
	// Mode strings and different tool order) must deduplicate rather than duplicate.
	futureSame := future.In(time.FixedZone("UTC+2", 2*3600))
	merged, err := MergeLiveSessionRulesIntoLayers(base, []api.PolicyRule{
		{Action: "allow", Door: "net", Target: "TIMED.EXAMPLE", Layer: "session", ExpiresAt: &futureSame},
		{Action: "allow", Door: "net", Target: "api.anthropic.com", Layer: "session", Tools: []string{"code_execution", "web_search"}},
	}, now)
	if err != nil {
		t.Fatalf("MergeLiveSessionRulesIntoLayers(dedup): %v", err)
	}
	var sessRules []api.Rule
	for _, l := range merged {
		if l.Kind == api.LayerSession {
			sessRules = l.Rules
		}
	}
	if len(sessRules) != 2 {
		t.Fatalf("session rules = %d (%+v), want 2 without duplicates", len(sessRules), sessRules)
	}

	// 2. Malformed live rule must propagate a merge error instead of silently dropping live grants.
	if _, err := MergeLiveSessionRulesIntoLayers(base, []api.PolicyRule{
		{Action: "deny", Door: "net", Target: "bad host with spaces", Layer: "session"},
	}, now); err == nil {
		t.Fatal("MergeLiveSessionRulesIntoLayers accepted invalid live rule without returning error")
	}
}
