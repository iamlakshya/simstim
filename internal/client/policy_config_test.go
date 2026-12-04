package client

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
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
}

func TestRepoOriginPreservesContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := RepoOrigin(ctx, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Fatalf("RepoOrigin cancelled = %v, want context.Canceled", err)
	}
}
