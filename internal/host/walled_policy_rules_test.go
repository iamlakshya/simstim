package host

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestManifestLayersPersistenceAndPolicyOps(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	now := time.Now().UTC()
	m := &Manifest{
		Schema:       1,
		ID:           "p112test",
		Name:         "api-work",
		CreatedAt:    now,
		Agent:        AgentInfo{Kind: "claude", Argv: []string{"/bin/sh"}},
		Cwd:          t.TempDir(),
		RepoSections: []string{"github.com/acme/*", "github.com/acme/api"},
		Wall: &WallRecord{
			Level: "process", Driver: "process", Preset: "balanced",
			Profile: "review", Repo: "github.com/acme/api", At: now,
		},
		Layers: []api.Layer{
			{
				Kind:    api.LayerAll,
				Sandbox: &api.LayerSandbox{Preset: "balanced"},
				Network: &api.LayerNetwork{Deny: []string{"pastebin.com"}},
				Lock:    &api.Lock{Network: &api.LayerNetwork{Deny: []string{"evil.example"}}},
			},
			{
				Kind:    api.LayerRepo,
				Name:    "github.com/acme/api",
				Network: &api.LayerNetwork{Allow: []string{"api.acme.example"}},
			},
			{
				Kind:    api.LayerProfile,
				Name:    "review",
				Sandbox: &api.LayerSandbox{Preset: "locked"},
			},
		},
	}
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := LoadManifest(m.ID)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if loaded.Wall.Profile != "review" || loaded.Wall.Repo != "github.com/acme/api" || len(loaded.RepoSections) != 2 || len(loaded.Layers) != 3 {
		t.Fatalf("reloaded manifest lost layer metadata: %+v", loaded)
	}

	// Applying a session rule against a locked host fails with policy_locked.
	if _, _, err := ApplySessionRuleToManifest(loaded, api.PolicyAddArgs{
		ID:     loaded.ID,
		Action: "allow",
		Door:   string(api.DoorNet),
		Target: "evil.example",
	}); err == nil {
		t.Fatal("expected policy_locked for evil.example")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "policy_locked" {
			t.Fatalf("err = %T %v, want *proto.Error{Code: policy_locked}", err, err)
		}
	}

	// Applying a normal session allow updates Layers, Policy and PolicyTOML.
	rule, tomlDoc, err := ApplySessionRuleToManifest(loaded, api.PolicyAddArgs{
		ID:     loaded.ID,
		Action: "allow",
		Door:   string(api.DoorNet),
		Target: "api.stripe.com",
	})
	if err != nil {
		t.Fatalf("ApplySessionRuleToManifest: %v", err)
	}
	if !strings.HasPrefix(rule.ID, "g") || len(rule.ID) != 7 {
		t.Fatalf("unexpected rule: %+v", rule)
	}
	if !strings.Contains(tomlDoc, "api.stripe.com") || !strings.Contains(tomlDoc, "evil.example") {
		t.Fatalf("PolicyTOML missing expected targets:\n%s", tomlDoc)
	}
	if _, err := egress.ParsePolicy([]byte(tomlDoc)); err != nil {
		t.Fatalf("generated PolicyTOML failed egress.ParsePolicy: %v\n%s", err, tomlDoc)
	}

	// Removing by deterministic ID drops the session rule and preserves repo/all rules.
	rmRule, tomlAfter, err := RemoveSessionRuleFromManifest(loaded, rule.ID)
	if err != nil {
		t.Fatalf("RemoveSessionRuleFromManifest: %v", err)
	}
	if rmRule.ID != rule.ID || strings.Contains(tomlAfter, "api.stripe.com") || !strings.Contains(tomlAfter, "api.acme.example") {
		t.Fatalf("unexpected removal state: rule=%+v toml=\n%s", rmRule, tomlAfter)
	}
	// Missing-rule hint uses immutable session ID and shell-quotes hostile
	// host/session values instead of interpolating raw m.Name (Codex #2).
	hostile := &Manifest{ID: "ab12cd34", HostName: "vps; rm -rf /", Name: "fix; touch /tmp/pwn", Wall: &WallRecord{Level: "process", Preset: "balanced"}}
	if _, _, merr := RemoveSessionRuleFromManifest(hostile, "missing.example"); merr == nil {
		t.Fatal("expected not_found error for missing rule")
	} else {
		var pe *proto.Error
		if !errors.As(merr, &pe) || pe.Code != "not_found" || strings.Contains(pe.Hint, "touch /tmp/pwn") || !strings.Contains(pe.Hint, "'vps; rm -rf //ab12cd34'") {
			t.Fatalf("missing rule hint = %q (err=%v), want shell-quoted host/id without raw name", pe.Hint, merr)
		}
	}

	// Timed --for rules are excluded from static PolicyTOML (replayed live with deadline).
	future := time.Now().UTC().Add(1 * time.Hour)
	if _, tomlTimed, err := ApplySessionRuleToManifest(loaded, api.PolicyAddArgs{
		ID:        loaded.ID,
		Action:    "allow",
		Door:      string(api.DoorNet),
		Target:    "temp.example.com",
		ExpiresAt: &future,
	}); err != nil {
		t.Fatalf("ApplySessionRuleToManifest(--for): %v", err)
	} else if strings.Contains(tomlTimed, "temp.example.com") {
		t.Fatalf("--for rule leaked into static PolicyTOML:\n%s", tomlTimed)
	}

	// RebuildPolicyTOML and PolicySnapshotFromManifest work across reloads.
	if err := loaded.Save(); err != nil {
		t.Fatalf("Save after rules: %v", err)
	}
	reloaded, err := LoadManifest(loaded.ID)
	if err != nil {
		t.Fatalf("LoadManifest 2: %v", err)
	}
	rebuilt, err := RebuildPolicyTOML(reloaded)
	if err != nil {
		t.Fatalf("RebuildPolicyTOML: %v", err)
	}
	if _, err := egress.ParsePolicy([]byte(rebuilt)); err != nil {
		t.Fatalf("RebuildPolicyTOML invalid: %v\n%s", err, rebuilt)
	}
	snap, err := PolicySnapshotFromManifest(reloaded)
	if err != nil {
		t.Fatalf("PolicySnapshotFromManifest: %v", err)
	}
	if snap.Profile != "review" || snap.Preset != "locked" || snap.Policy == nil {
		t.Fatalf("PolicySnapshotFromManifest = %+v", snap)
	}
}

func TestRemoveSessionPushRuleDoesNotRegenerate(t *testing.T) {
	m := &Manifest{
		ID:   "pushrm1",
		Wall: &WallRecord{Level: "process", Preset: "balanced"},
		Layers: []api.Layer{{
			Kind:    api.LayerSession,
			Network: &api.LayerNetwork{Push: []string{"github.com/org/repo"}},
		}},
	}
	initTOML, err := RebuildPolicyTOML(m)
	if err != nil {
		t.Fatalf("RebuildPolicyTOML: %v", err)
	}
	m.Wall.PolicyTOML = initTOML
	if !strings.Contains(initTOML, "github.com/org/repo") {
		t.Fatalf("initial TOML missing push rule:\n%s", initTOML)
	}
	removed, afterTOML, err := RemoveSessionRuleFromManifest(m, "github.com/org/repo")
	if err != nil {
		t.Fatalf("RemoveSessionRuleFromManifest: %v", err)
	}
	if removed.Target != "github.com/org/repo" {
		t.Fatalf("removed = %+v", removed)
	}
	if strings.Contains(afterTOML, "github.com/org/repo") {
		t.Fatalf("removed push rule regenerated in PolicyTOML:\n%s", afterTOML)
	}
}

func TestSessionToolGrantsValidatedPersistedAndRemovable(t *testing.T) {
	m := &Manifest{
		ID:   "tools1",
		Wall: &WallRecord{Level: "process", Preset: "balanced"},
	}
	// Unknown tool grant must fail without mutating m.
	_, _, err := ApplySessionRuleToManifest(m, api.PolicyAddArgs{
		Action: "allow",
		Target: "api.openai.com",
		Tools:  []string{"bogus_tool"},
	})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "model_tools_invalid" {
		t.Fatalf("bad tool err = %v, want model_tools_invalid", err)
	}
	if len(m.Layers) != 0 {
		t.Fatalf("failed tool grant mutated m.Layers: %+v", m.Layers)
	}

	// Valid tool grant writes [network.model_tools], NOT plain allow, and survives Rebuild + Snapshot.
	rule, tomlOut, err := ApplySessionRuleToManifest(m, api.PolicyAddArgs{
		Action: "allow",
		Target: "api.openai.com",
		Tools:  []string{"web_search"},
	})
	if err != nil {
		t.Fatalf("ApplySessionRuleToManifest(tools): %v", err)
	}
	cfg, err := egress.ParsePolicy([]byte(tomlOut))
	if err != nil {
		t.Fatalf("ParsePolicy: %v\n%s", err, tomlOut)
	}
	if !slices.Contains(cfg.Network.ModelTools["api.openai.com"], "web_search") {
		t.Fatalf("PolicyTOML missing model_tools web_search:\n%s", tomlOut)
	}
	if slices.Contains(cfg.Network.Allow, "api.openai.com") {
		t.Fatalf("tool grant turned into ordinary network allow:\n%s", tomlOut)
	}
	snap, err := PolicySnapshotFromManifest(m)
	if err != nil {
		t.Fatalf("PolicySnapshotFromManifest: %v", err)
	}
	foundTool := false
	for _, r := range snap.Rules {
		if r.Target == "api.openai.com" && slices.Contains(r.Tools, "web_search") && r.ID == rule.ID {
			foundTool = true
		}
	}
	if !foundTool {
		t.Fatalf("PolicySnapshotFromManifest dropped tool grant %+v: %+v", rule, snap.Rules)
	}

	// Removing by rule ID clears the tool grant from PolicyTOML.
	_, tomlAfter, err := RemoveSessionRuleFromManifest(m, rule.ID)
	if err != nil {
		t.Fatalf("RemoveSessionRuleFromManifest(tools): %v", err)
	}
	if strings.Contains(tomlAfter, "web_search") {
		t.Fatalf("removed tool grant stayed in PolicyTOML:\n%s", tomlAfter)
	}
}

func TestSessionToolGrantRemovableByMergedIDWithLowerLayer(t *testing.T) {
	m := &Manifest{
		ID:   "tools-merged",
		Wall: &WallRecord{Level: "process", Preset: "balanced"},
		Layers: []api.Layer{{
			Kind: api.LayerAll,
			Network: &api.LayerNetwork{
				ModelTools: map[string][]string{
					"api.openai.com": {"web_search"},
				},
			},
		}},
	}
	rule, tomlOut, err := ApplySessionRuleToManifest(m, api.PolicyAddArgs{
		Action: "allow",
		Target: "api.openai.com",
		Tools:  []string{"web_fetch"},
	})
	if err != nil {
		t.Fatalf("ApplySessionRuleToManifest: %v", err)
	}
	cfg, err := egress.ParsePolicy([]byte(tomlOut))
	if err != nil {
		t.Fatalf("ParsePolicy: %v\n%s", err, tomlOut)
	}
	if !slices.Contains(cfg.Network.ModelTools["api.openai.com"], "web_search") ||
		!slices.Contains(cfg.Network.ModelTools["api.openai.com"], "web_fetch") {
		t.Fatalf("merged PolicyTOML missing tools: %+v", cfg.Network.ModelTools)
	}

	// Snapshot must report the same merged ID and mark it removable.
	snap, err := PolicySnapshotFromManifest(m)
	if err != nil {
		t.Fatalf("PolicySnapshotFromManifest: %v", err)
	}
	found := false
	for _, r := range snap.Rules {
		if r.ID == rule.ID && r.Target == "api.openai.com" && r.Removable {
			found = true
		}
	}
	if !found {
		t.Fatalf("PolicySnapshotFromManifest missing removable merged tool rule %+v: %+v", rule, snap.Rules)
	}

	// Removing by the merged rule ID must drop only the session tool and keep the lower-layer tool.
	removed, afterTOML, err := RemoveSessionRuleFromManifest(m, rule.ID)
	if err != nil {
		t.Fatalf("RemoveSessionRuleFromManifest(%q): %v", rule.ID, err)
	}
	if removed.ID != rule.ID || !slices.Equal(removed.Tools, []string{"web_fetch"}) {
		t.Fatalf("removed = %+v, want ID=%q Tools=[web_fetch]", removed, rule.ID)
	}
	afterCfg, err := egress.ParsePolicy([]byte(afterTOML))
	if err != nil {
		t.Fatalf("ParsePolicy after remove: %v\n%s", err, afterTOML)
	}
	if !slices.Equal(afterCfg.Network.ModelTools["api.openai.com"], []string{"web_search"}) {
		t.Fatalf("ModelTools after remove = %v, want [web_search]", afterCfg.Network.ModelTools["api.openai.com"])
	}
}

func TestApplyAndRemovePreserveWallFloor(t *testing.T) {
	m := &Manifest{
		ID:   "floor1",
		Wall: &WallRecord{Level: "microvm", Preset: "balanced", Floor: "microvm"},
		Layers: []api.Layer{{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Wall: "process", Preset: "balanced"},
		}},
	}
	rule, _, err := ApplySessionRuleToManifest(m, api.PolicyAddArgs{
		Action: "allow",
		Target: "api.example.com",
	})
	if err != nil {
		t.Fatalf("ApplySessionRuleToManifest: %v", err)
	}
	if m.Policy == nil || m.Policy.Sandbox.Wall != "microvm" {
		t.Fatalf("m.Policy.Sandbox.Wall after apply = %+v, want microvm floor enforced", m.Policy)
	}
	if _, _, err := RemoveSessionRuleFromManifest(m, rule.ID); err != nil {
		t.Fatalf("RemoveSessionRuleFromManifest: %v", err)
	}
	if m.Policy == nil || m.Policy.Sandbox.Wall != "microvm" {
		t.Fatalf("m.Policy.Sandbox.Wall after remove = %+v, want microvm floor enforced", m.Policy)
	}

	// Collision-extended displayed IDs must be removable while rejecting the
	// colliding sibling's ID and the ambiguous short 7-char prefix.
	colM := &Manifest{
		ID:   "col1",
		Wall: &WallRecord{Level: "microvm", Preset: "balanced", Floor: "microvm"},
		Layers: []api.Layer{
			{Kind: api.LayerAll, Network: &api.LayerNetwork{Allow: []string{"allow-10578.example.com"}}},
			{Kind: api.LayerSession, Network: &api.LayerNetwork{Deny: []string{"deny-3860.example.com"}}},
		},
	}
	pol, err := mergedPolicyForManifest(colM)
	if err != nil {
		t.Fatalf("mergedPolicyForManifest: %v", err)
	}
	var allID, sessID string
	for _, r := range pol.Rules {
		switch r.Target {
		case "allow-10578.example.com":
			allID = r.ID
		case "deny-3860.example.com":
			sessID = r.ID
		}
	}
	if len(sessID) <= 7 || allID == sessID {
		t.Fatalf("expected collision-extended IDs, got all=%q session=%q", allID, sessID)
	}
	if _, _, err := RemoveSessionRuleFromManifest(colM, allID); err == nil {
		t.Fatalf("RemoveSessionRuleFromManifest(%q from all layer) succeeded, want error", allID)
	}
	if _, _, err := RemoveSessionRuleFromManifest(colM, sessID[:7]); err == nil {
		t.Fatalf("RemoveSessionRuleFromManifest(ambiguous short %q) succeeded, want error", sessID[:7])
	}
	rmRule, _, err := RemoveSessionRuleFromManifest(colM, sessID)
	if err != nil {
		t.Fatalf("RemoveSessionRuleFromManifest(%q): %v", sessID, err)
	}
	if rmRule.Target != "deny-3860.example.com" {
		t.Fatalf("removed target = %q, want deny-3860.example.com", rmRule.Target)
	}
}
