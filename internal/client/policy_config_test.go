package client

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestRemoveConfigPolicyRulePushPrefersExactCaseAndAvoidsEqualFold(t *testing.T) {
	netTbl := map[string]any{
		"push": []string{"forge.example/team/repo", "forge.example/team/Repo"},
	}
	key, remaining, removed, ok := matchConfigPolicyRuleRemoval(netTbl, "all", "", "forge.example/team/Repo")
	if !ok || key != "push" || removed != "forge.example/team/Repo" {
		t.Fatalf("matchConfigPolicyRuleRemoval = (%q, %v, %q, %v), want push/forge.example/team/Repo", key, remaining, removed, ok)
	}
	if !slices.Equal(remaining, []string{"forge.example/team/repo"}) {
		t.Fatalf("remaining = %v, want [forge.example/team/repo]", remaining)
	}

	// Non-push net door still matches hostnames case-insensitively.
	netTbl2 := map[string]any{"allow": []string{"api.example.com"}}
	key, remaining, removed, ok = matchConfigPolicyRuleRemoval(netTbl2, "all", "", "API.EXAMPLE.COM")
	if !ok || key != "allow" || removed != "api.example.com" || len(remaining) != 0 {
		t.Fatalf("net door case-insensitive removal = (%q, %v, %q, %v)", key, remaining, removed, ok)
	}

	// Collision-extended displayed rule IDs match their exact rule and reject sibling extended IDs.
	netTbl3 := map[string]any{"allow": []string{"allow-10578.example.com"}}
	if _, _, _, ok := matchConfigPolicyRuleRemoval(netTbl3, "all", "", "gayzlhiq"); ok {
		t.Fatal("sibling extended ID gayzlhiq matched allow-10578.example.com")
	}
	key, remaining, removed, ok = matchConfigPolicyRuleRemoval(netTbl3, "all", "", "gayzlhiw")
	if !ok || key != "allow" || removed != "allow-10578.example.com" || len(remaining) != 0 {
		t.Fatalf("extended ID removal = (%q, %v, %q, %v), want allow/allow-10578.example.com", key, remaining, removed, ok)
	}

	// Host-layer removal supports [host.network] push rules by rule ID, exact case,
	// and normalised repo URL, and prefers exact allow matches over fuzzy case-fold.
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	host := Host{
		Name: "box",
		SSH:  "box.example",
		Network: &PolicyNetwork{
			Allow: []string{"API.example.com", "api.example.com"},
			Push:  []string{"forge.example/team/repo", "forge.example/team/Repo", "forge.example/team/byid"},
		},
	}
	if err := st.SaveHosts(ctx, []Host{host}); err != nil {
		t.Fatal(err)
	}
	pushID := api.PolicyRuleID(string(api.LayerHost), "box", "allow", string(api.DoorPush), "forge.example/team/byid", "")
	if got, err := RemoveHostPolicyRule(ctx, "box", pushID, false); err != nil || got != "forge.example/team/byid" {
		t.Fatalf("RemoveHostPolicyRule(push ID) = (%q, %v), want forge.example/team/byid", got, err)
	}
	if got, err := RemoveHostPolicyRule(ctx, "box", "forge.example/team/Repo", false); err != nil || got != "forge.example/team/Repo" {
		t.Fatalf("RemoveHostPolicyRule(exact push case) = (%q, %v), want forge.example/team/Repo", got, err)
	}
	if got, err := RemoveHostPolicyRule(ctx, "box", "https://forge.example/team/repo.git", false); err != nil || got != "forge.example/team/repo" {
		t.Fatalf("RemoveHostPolicyRule(normalised push) = (%q, %v), want forge.example/team/repo", got, err)
	}
	if got, err := RemoveHostPolicyRule(ctx, "box", "api.example.com", false); err != nil || got != "api.example.com" {
		t.Fatalf("RemoveHostPolicyRule(exact allow over fold) = (%q, %v), want api.example.com", got, err)
	}
	after, err := st.FindHost("box")
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Network.Push) != 0 || !slices.Equal(after.Network.Allow, []string{"API.example.com"}) {
		t.Fatalf("after host rules = (allow=%v push=%v), want ([API.example.com] [])", after.Network.Allow, after.Network.Push)
	}
}

func TestAddConfigPolicyDoorRuleSkipsSaveWhenUnchanged(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	const original = "# keep my comment\n[network]\nallow = [\"api.example.com\"]\n"
	if err := os.WriteFile(st.SettingsPath(), []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	_, added, err := AddConfigPolicyRule(ctx, "all", "", "allow", "api.example.com")
	if err != nil || added {
		t.Fatalf("AddConfigPolicyRule duplicate = (added=%v, err=%v), want (false, nil)", added, err)
	}
	after, err := os.ReadFile(st.SettingsPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != original {
		t.Fatalf("unchanged AddConfigPolicyRule rewrote config.toml:\ngot:\n%s\nwant:\n%s", after, original)
	}

	// Refuses to save an encoded config.toml larger than MaxConfigBytes while
	// keeping the existing file intact.
	oversized := map[string]any{
		"network": map[string]any{
			"allow": []string{strings.Repeat("a", MaxConfigBytes)},
		},
	}
	err = saveConfigMap(ctx, oversized)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "config_too_big" || ue.Kind != KindRefused {
		t.Fatalf("saveConfigMap(oversized) = %v, want config_too_big/KindRefused", err)
	}
	after, err = os.ReadFile(st.SettingsPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != original {
		t.Fatalf("oversized saveConfigMap modified existing config.toml")
	}
}

func TestRepoOriginPreservesContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := RepoOrigin(ctx, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Fatalf("RepoOrigin cancelled = %v, want context.Canceled", err)
	}
}

func TestAddConfigPolicyDoorRulesAtomicBatch(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	if err := os.MkdirAll(st.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	const initial = "# keep my comment\n[lock.network]\ndeny = [\"locked.example\"]\n[network]\nallow = [\"existing.example\"]\n"
	if err := os.WriteFile(st.SettingsPath(), []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	// Second target invalid: config.toml stays untouched (no partial write).
	if _, _, err := AddConfigPolicyDoorRules(ctx, "all", "", "allow", api.DefaultPolicyDoor, []string{"first.example", "not a host!"}); err == nil {
		t.Fatal("AddConfigPolicyDoorRules accepted batch with invalid target")
	}
	if raw, _ := os.ReadFile(st.SettingsPath()); string(raw) != initial {
		t.Fatalf("invalid batch modified config.toml:\n%s", raw)
	}

	// Second target denied by [lock]: config.toml stays untouched (no partial write).
	if _, _, err := AddConfigPolicyDoorRules(ctx, "all", "", "allow", api.DefaultPolicyDoor, []string{"first.example", "locked.example"}); err == nil {
		t.Fatal("AddConfigPolicyDoorRules accepted batch violating [lock]")
	}
	if raw, _ := os.ReadFile(st.SettingsPath()); string(raw) != initial {
		t.Fatalf("locked batch modified config.toml:\n%s", raw)
	}

	// Cancelled context: returns context.Canceled and leaves config.toml untouched.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := AddConfigPolicyDoorRules(cctx, "all", "", "allow", api.DefaultPolicyDoor, []string{"first.example", "second.example"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled batch err = %v, want context.Canceled", err)
	}
	if raw, _ := os.ReadFile(st.SettingsPath()); string(raw) != initial {
		t.Fatalf("cancelled batch modified config.toml:\n%s", raw)
	}

	// Valid batch with duplicate entries commits once, deduplicates, and returns an ID per input target.
	ids, added, err := AddConfigPolicyDoorRules(ctx, "all", "", "allow", api.DefaultPolicyDoor, []string{"first.example", "second.example", "first.example", "existing.example"})
	if err != nil {
		t.Fatalf("AddConfigPolicyDoorRules valid batch: %v", err)
	}
	if added != 2 || len(ids) != 4 || ids[0] != ids[2] {
		t.Fatalf("valid batch = (ids=%v, added=%d), want 4 IDs (0==2) and added=2", ids, added)
	}
	s, err := st.LoadSettingsRawStrict()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.Network.Allow, []string{"existing.example", "first.example", "second.example"}) {
		t.Fatalf("saved allow = %v, want [existing.example first.example second.example]", s.Network.Allow)
	}

	// Repeating already-present rules skips saving (preserving file bytes).
	before, err := os.ReadFile(st.SettingsPath())
	if err != nil {
		t.Fatal(err)
	}
	ids2, added2, err := AddConfigPolicyDoorRules(ctx, "all", "", "allow", api.DefaultPolicyDoor, []string{"first.example", "second.example"})
	if err != nil || added2 != 0 || len(ids2) != 2 {
		t.Fatalf("idempotent batch = (ids=%v, added=%d, err=%v), want 2 IDs, added=0, nil", ids2, added2, err)
	}
	if after, _ := os.ReadFile(st.SettingsPath()); string(after) != string(before) {
		t.Fatal("idempotent batch rewrote config.toml")
	}
}
