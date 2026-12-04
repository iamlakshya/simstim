package grant

import (
	"slices"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestDiffLivePolicyChangesIncludesLocksAndDefaults(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	basePol, err := Merge([]api.Layer{
		{Kind: api.LayerAll},
	}, MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("Merge base: %v", err)
	}
	lockedPol, err := Merge([]api.Layer{
		{
			Kind: api.LayerAll,
			Lock: &api.Lock{
				Network: &api.LayerNetwork{Deny: []string{"locked.example.com"}},
			},
		},
	}, MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("Merge locked: %v", err)
	}

	if BuildEgressTOML(basePol, "", "") == BuildEgressTOML(lockedPol, "", "") {
		t.Fatal("expected lock.network.deny to change BuildEgressTOML output")
	}

	added := DiffLivePolicyChanges(basePol, lockedPol)
	wantAdded := []LivePolicyChange{{Field: "lock.network.deny", Action: "+", Item: "locked.example.com"}}
	if !slices.Equal(added, wantAdded) {
		t.Fatalf("DiffLivePolicyChanges(add lock) = %+v, want %+v", added, wantAdded)
	}

	removed := DiffLivePolicyChanges(lockedPol, basePol)
	wantRemoved := []LivePolicyChange{{Field: "lock.network.deny", Action: "-", Item: "locked.example.com"}}
	if !slices.Equal(removed, wantRemoved) {
		t.Fatalf("DiffLivePolicyChanges(remove lock) = %+v, want %+v", removed, wantRemoved)
	}

	// Empty defaults must match BuildEgressTOML's implicit defaults ("open" / "deny").
	implicitDefault := &api.Policy{}
	explicitDefault := &api.Policy{
		Sandbox: api.LayerSandbox{Preset: api.DefaultSandboxPreset},
		Network: api.LayerNetwork{Unknown: "deny"},
	}
	if BuildEgressTOML(implicitDefault, "", "") != BuildEgressTOML(explicitDefault, "", "") {
		t.Fatal("implicit and explicit default policies produced different BuildEgressTOML")
	}
	if got := DiffLivePolicyChanges(implicitDefault, explicitDefault); len(got) != 0 {
		t.Fatalf("DiffLivePolicyChanges(implicit vs explicit defaults) = %+v, want empty", got)
	}
}
