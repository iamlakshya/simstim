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
	"github.com/iamlakshya/simstim/internal/grant"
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
	snap := PolicySnapshotFromManifest(reloaded)
	if snap.Profile != "review" || snap.Preset != "locked" || snap.Policy == nil {
		t.Fatalf("PolicySnapshotFromManifest = %+v", snap)
	}
}

func TestResolveWalledPolicyPreservesLayerSettingsOverDefaults(t *testing.T) {
	budget := int64(50000)
	a := NewArgs{
		Wall: "process",
		Layers: []api.Layer{
			{
				Kind: api.LayerProfile,
				Name: "tight",
				Sandbox: &api.LayerSandbox{
					Preset:          "locked",
					PackageManagers: "strict",
				},
				Network: &api.LayerNetwork{
					MinReleaseAge: "14d",
					UploadBudget:  "32M",
					ModelBudget:   &budget,
				},
			},
		},
	}
	ws, err := checkWalledSettings(a)
	if err != nil {
		t.Fatalf("checkWalledSettings: %v", err)
	}
	rpol, err := resolveWalledPolicy(a, "tight-sess", "claude", ws)
	if err != nil {
		t.Fatalf("resolveWalledPolicy: %v", err)
	}
	if rpol.pkgLevel != "strict" || rpol.minAge != "14d" || rpol.uploadBudget != "32M" || rpol.modelBudget != 50000 {
		t.Fatalf("resolved settings overwritten by defaults: pkg=%q minAge=%q upload=%q modelBudget=%d",
			rpol.pkgLevel, rpol.minAge, rpol.uploadBudget, rpol.modelBudget)
	}
	cfg, err := egress.ParsePolicy([]byte(rpol.policyTOML))
	if err != nil {
		t.Fatalf("egress.ParsePolicy(PolicyTOML): %v\n%s", err, rpol.policyTOML)
	}
	if cfg.Sandbox.PackageManagers != "strict" || cfg.Network.MinReleaseAge != "14d" ||
		cfg.Network.UploadBudget != "32M" || cfg.Network.ModelBudget != 50000 {
		t.Errorf("PolicyTOML parsed as sandbox=%+v network=%+v, want package_managers=strict min_release_age=14d upload_budget=32M model_budget=50000:\n%s",
			cfg.Sandbox, cfg.Network, rpol.policyTOML)
	}
}

func TestPolicyAllowedPortsAndNonEgressSnapshot(t *testing.T) {
	m := &Manifest{
		ID:   "portpol1",
		Name: "dev",
		Wall: &WallRecord{Level: "process", Driver: "process", Preset: "open"},
	}

	// Applying a session port rule on a manifest without prior layers seeds
	// LayerAll from Wall (preserving preset="open") and allows port 8768.
	rule, _, err := ApplySessionRuleToManifest(m, api.PolicyAddArgs{
		ID:     m.ID,
		Action: "allow",
		Door:   string(api.DoorPort),
		Target: "8768",
	})
	if err != nil {
		t.Fatalf("ApplySessionRuleToManifest(allow port 8768): %v", err)
	}
	if got := PolicyAllowedPorts(m); !slices.Equal(got, []int{8768}) {
		t.Fatalf("PolicyAllowedPorts = %v, want [8768]", got)
	}
	if m.Wall.Preset != "open" {
		t.Fatalf("Wall.Preset = %q, want open preserved", m.Wall.Preset)
	}

	// EnrichPolicySnapshot keeps port rules alongside live egress net rules.
	snap, err := EnrichPolicySnapshot(api.PolicySnapshot{
		Rules: []api.PolicyRule{{ID: "net1", Action: "allow", Door: "net", Target: "example.com", Layer: "preset"}},
	}, m)
	if err != nil {
		t.Fatalf("EnrichPolicySnapshot: %v", err)
	}
	var sawPort bool
	for _, r := range snap.Rules {
		if r.ID == rule.ID && r.Door == string(api.DoorPort) && r.Target == "8768" {
			sawPort = true
		}
	}
	if !sawPort {
		t.Fatalf("EnrichPolicySnapshot dropped port rule %s: %+v", rule.ID, snap.Rules)
	}

	// A deny rule for the same port beats the allow rule.
	if _, _, err := ApplySessionRuleToManifest(m, api.PolicyAddArgs{
		ID:     m.ID,
		Action: "deny",
		Door:   string(api.DoorPort),
		Target: "8768",
	}); err != nil {
		t.Fatalf("ApplySessionRuleToManifest(deny port 8768): %v", err)
	}
	if got := PolicyAllowedPorts(m); len(got) != 0 {
		t.Fatalf("PolicyAllowedPorts after deny = %v, want empty", got)
	}

	// Removing the deny rule restores 8768; lockdown then pauses session allows.
	if _, _, err := RemoveSessionRuleFromManifest(m, "8768"); err != nil {
		t.Fatalf("RemoveSessionRuleFromManifest: %v", err)
	}
	if _, _, err := ApplySessionRuleToManifest(m, api.PolicyAddArgs{
		ID:     m.ID,
		Action: "allow",
		Door:   string(api.DoorPort),
		Target: "8768",
	}); err != nil {
		t.Fatalf("re-allow port 8768: %v", err)
	}
	m.Layers = append(m.Layers, grant.LockdownLayer())
	if got := PolicyAllowedPorts(m); len(got) != 0 {
		t.Fatalf("PolicyAllowedPorts under lockdown = %v, want empty", got)
	}
}

func TestResolveWalledPolicyRejectsFlatOverrideOfLockedField(t *testing.T) {
	lanFalse := false
	lanTrue := true
	cases := []struct {
		name string
		args NewArgs
	}{
		{
			name: "package_managers_locked",
			args: NewArgs{
				PackageManagers: "off",
				Layers: []api.Layer{{
					Kind: api.LayerAll,
					Lock: &api.Lock{Sandbox: &api.LayerSandbox{PackageManagers: "strict"}},
				}},
			},
		},
		{
			name: "network_lan_locked",
			args: NewArgs{
				NetworkLAN: &lanTrue,
				Layers: []api.Layer{{
					Kind: api.LayerAll,
					Lock: &api.Lock{Network: &api.LayerNetwork{LAN: &lanFalse}},
				}},
			},
		},
		{
			name: "network_deny_locked",
			args: NewArgs{
				NetworkAllow: []string{"evil.example"},
				Layers: []api.Layer{{
					Kind: api.LayerAll,
					Lock: &api.Lock{Network: &api.LayerNetwork{Deny: []string{"evil.example"}}},
				}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ws, err := checkWalledSettings(tc.args)
			if err != nil {
				t.Fatalf("checkWalledSettings: %v", err)
			}
			_, err = resolveWalledPolicy(tc.args, "sess", "claude", ws)
			var pe *proto.Error
			if !errors.As(err, &pe) || pe.Code != "policy_locked" {
				t.Fatalf("resolveWalledPolicy err = %v, want policy_locked", err)
			}
		})
	}
}

func TestResolveWalledPolicyLockdownPreservesFlatSettings(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	if err := SetHostLockdown(true); err != nil {
		t.Fatalf("SetHostLockdown(true): %v", err)
	}
	defer func() { _ = SetHostLockdown(false) }()

	args := NewArgs{
		Preset:          "balanced",
		PackageManagers: "strict",
		ModelBudget:     42000,
		NetworkDeny:     []string{"evil.example"},
		NetworkAllow:    []string{"allowed.example"},
		NetworkPush:     []string{"github.com/acme/app"},
		NetworkModelTools: map[string][]string{
			"api.anthropic.com": {"web_search"},
		},
		NetworkUnknown: "classify",
		Classifier: &api.ClassifierConfig{
			Judge:    "model",
			Endpoint: "http://127.0.0.1:11434/v1",
			Model:    "qwen2.5:7b",
			Key:      "JUDGE_KEY",
		},
	}
	ws, err := checkWalledSettings(args)
	if err != nil {
		t.Fatalf("checkWalledSettings: %v", err)
	}
	rpol, err := resolveWalledPolicy(args, "locked-sess", "claude", ws)
	if err != nil {
		t.Fatalf("resolveWalledPolicy: %v", err)
	}
	cfg, err := egress.ParsePolicy([]byte(rpol.policyTOML))
	if err != nil {
		t.Fatalf("ParsePolicy: %v\n%s", err, rpol.policyTOML)
	}
	if cfg.Sandbox.Preset != egress.PresetLocked || cfg.Network.Unknown != egress.UnknownDeny || cfg.Network.LAN == nil || *cfg.Network.LAN {
		t.Fatalf("lockdown did not tighten preset/unknown/lan: sandbox=%+v network=%+v", cfg.Sandbox, cfg.Network)
	}
	if cfg.Sandbox.PackageManagers != "strict" || cfg.Network.ModelBudget != 42000 ||
		!slices.Contains(cfg.Network.Deny, "evil.example") ||
		!slices.Contains(cfg.Network.Allow, "allowed.example") ||
		!slices.Contains(cfg.Network.Push, "github.com/acme/app") ||
		!slices.Contains(cfg.Network.ModelTools["api.anthropic.com"], "web_search") ||
		cfg.Classifier.Key != "JUDGE_KEY" {
		t.Fatalf("lockdown dropped flat settings: sandbox=%+v network=%+v classifier=%+v",
			cfg.Sandbox, cfg.Network, cfg.Classifier)
	}
}

func TestSeedLayersFromWallPreservesExistingPolicyTOML(t *testing.T) {
	m := &Manifest{
		ID: "legacy1",
		Wall: &WallRecord{
			Level:  "process",
			Preset: "balanced",
			PolicyTOML: `[sandbox]
preset = "balanced"
package_managers = "strict"

[network]
unknown = "deny"
allow = ["good.example"]
deny = ["evil.example"]
push = ["github.com/org/repo"]

[network.model_tools]
"api.anthropic.com" = ["web_fetch"]

[classifier]
judge = "model"
endpoint = "http://127.0.0.1:11434/v1"
model = "qwen2.5:7b"
key = "JUDGE_KEY"

[lock.network]
deny = ["locked.example"]
`,
		},
	}
	_, tomlOut, err := ApplySessionRuleToManifest(m, api.PolicyAddArgs{
		Action: "allow",
		Door:   string(api.DoorPort),
		Target: "8080",
	})
	if err != nil {
		t.Fatalf("ApplySessionRuleToManifest: %v", err)
	}
	cfg, err := egress.ParsePolicy([]byte(tomlOut))
	if err != nil {
		t.Fatalf("ParsePolicy: %v\n%s", err, tomlOut)
	}
	if !slices.Contains(cfg.Network.Allow, "good.example") ||
		!slices.Contains(cfg.Network.Deny, "evil.example") ||
		!slices.Contains(cfg.Network.Push, "github.com/org/repo") ||
		!slices.Contains(cfg.Network.ModelTools["api.anthropic.com"], "web_fetch") ||
		cfg.Classifier.Key != "JUDGE_KEY" ||
		!slices.Contains(cfg.Lock.Network.Deny, "locked.example") {
		t.Fatalf("seedLayersFromWall dropped rules from PolicyTOML:\ncfg=%+v\ntoml=\n%s", cfg, tomlOut)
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
	snap := PolicySnapshotFromManifest(m)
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
	snap := PolicySnapshotFromManifest(m)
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

func TestRebuildAndCheckFailClosedOnMergeError(t *testing.T) {
	stalePol := &api.Policy{
		Rules: []api.Rule{{Action: "allow", Door: string(api.DoorPort), Target: "8080"}},
	}
	m := &Manifest{
		ID:     "mergeerr1",
		Policy: stalePol,
		Wall:   &WallRecord{Level: "process", PolicyTOML: "# stale\n"},
		Layers: []api.Layer{
			{Kind: api.LayerAll, Lock: &api.Lock{Sandbox: &api.LayerSandbox{PackageManagers: "strict"}}},
			{Kind: api.LayerSession, Sandbox: &api.LayerSandbox{PackageManagers: "off"}},
		},
	}
	if got, err := RebuildPolicyTOML(m); err == nil {
		t.Fatalf("RebuildPolicyTOML succeeded with %q, want merge error", got)
	}
	if ports := PolicyAllowedPorts(m); len(ports) != 0 {
		t.Fatalf("PolicyAllowedPorts fell back to stale policy: %v", ports)
	}
	dec := CheckPolicyManifest(m, api.PolicyCheckArgs{Door: string(api.DoorPort), Target: "8080"})
	if dec.Action != "deny" || !strings.Contains(dec.Reason, "could not be merged") {
		t.Fatalf("CheckPolicyManifest = %+v, want fail-closed deny", dec)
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
}

func TestResolveWalledPolicyMicroVMSandboxOverridesAndLocks(t *testing.T) {
	f, tr := false, true
	cp5, cp0, cp3 := 5, 0, 3
	lockedCases := []struct {
		name string
		args NewArgs
	}{
		{
			name: "sudo_locked_false",
			args: NewArgs{
				Wall: "microvm",
				Sudo: true,
				Layers: []api.Layer{{
					Kind: api.LayerAll,
					Lock: &api.Lock{Sandbox: &api.LayerSandbox{Sudo: &f}},
				}},
			},
		},
		{
			name: "docker_locked_false",
			args: NewArgs{
				Wall:   "microvm",
				Docker: true,
				Layers: []api.Layer{{
					Kind: api.LayerAll,
					Lock: &api.Lock{Sandbox: &api.LayerSandbox{Docker: &f}},
				}},
			},
		},
		{
			name: "system_locked_reset",
			args: NewArgs{
				Wall:       "microvm",
				KeepSystem: true,
				Layers: []api.Layer{{
					Kind: api.LayerAll,
					Lock: &api.Lock{Sandbox: &api.LayerSandbox{System: "reset"}},
				}},
			},
		},
		{
			name: "checkpoints_locked",
			args: NewArgs{
				Wall:        "microvm",
				Checkpoints: &cp0,
				Layers: []api.Layer{{
					Kind: api.LayerAll,
					Lock: &api.Lock{Sandbox: &api.LayerSandbox{Checkpoints: &cp5}},
				}},
			},
		},
	}
	for _, tc := range lockedCases {
		t.Run(tc.name, func(t *testing.T) {
			ws, err := checkWalledSettings(tc.args)
			if err != nil {
				t.Fatalf("checkWalledSettings: %v", err)
			}
			_, err = resolveWalledPolicy(tc.args, "vm-sess", "claude", ws)
			var pe *proto.Error
			if !errors.As(err, &pe) || pe.Code != "policy_locked" {
				t.Fatalf("resolveWalledPolicy err = %v, want policy_locked", err)
			}
		})
	}

	// Unlocked layer values survive when flat args are omitted.
	inheritArgs := NewArgs{
		Wall: "microvm",
		Layers: []api.Layer{{
			Kind: api.LayerAll,
			Sandbox: &api.LayerSandbox{
				Sudo:        &tr,
				Docker:      &tr,
				System:      "keep",
				Checkpoints: &cp3,
			},
		}},
	}
	ws, err := checkWalledSettings(inheritArgs)
	if err != nil {
		t.Fatalf("checkWalledSettings(inherit): %v", err)
	}
	rpol, err := resolveWalledPolicy(inheritArgs, "vm-inherit", "claude", ws)
	if err != nil {
		t.Fatalf("resolveWalledPolicy(inherit): %v", err)
	}
	sb := rpol.policy.Sandbox
	if sb.Sudo == nil || !*sb.Sudo || sb.Docker == nil || !*sb.Docker ||
		sb.System != "keep" || sb.Checkpoints == nil || *sb.Checkpoints != 3 {
		t.Fatalf("inherited microVM sandbox fields lost: %+v", sb)
	}

	// Unlocked flat overrides merge into the session layer.
	ovArgs := NewArgs{
		Wall:        "microvm",
		Sudo:        true,
		Docker:      true,
		KeepSystem:  true,
		Checkpoints: &cp0,
		Layers:      []api.Layer{{Kind: api.LayerAll}},
	}
	ws, err = checkWalledSettings(ovArgs)
	if err != nil {
		t.Fatalf("checkWalledSettings(override): %v", err)
	}
	rpol, err = resolveWalledPolicy(ovArgs, "vm-ov", "claude", ws)
	if err != nil {
		t.Fatalf("resolveWalledPolicy(override): %v", err)
	}
	sb = rpol.policy.Sandbox
	if sb.Sudo == nil || !*sb.Sudo || sb.Docker == nil || !*sb.Docker ||
		sb.System != "keep" || sb.Checkpoints == nil || *sb.Checkpoints != 0 {
		t.Fatalf("flat microVM sandbox overrides lost: %+v", sb)
	}
}

func TestResolveWalledPolicyPartialClassifierOverridePreservesInherited(t *testing.T) {
	rate50 := 50
	rdapTrue := true
	a := NewArgs{
		Wall: "process",
		Classifier: &api.ClassifierConfig{
			Key: "NEW_JUDGE_KEY",
		},
		Layers: []api.Layer{{
			Kind:    api.LayerAll,
			Network: &api.LayerNetwork{Unknown: "classify"},
			Classifier: &api.LayerClassifier{
				Judge:      "model",
				Endpoint:   "https://judge.example/v1",
				Model:      "haiku",
				Key:        "OLD_JUDGE_KEY",
				Unsure:     "deny",
				MaxScope:   "once",
				Timeout:    "10s",
				Rate:       &rate50,
				RDAP:       &rdapTrue,
				Popularity: "/var/lib/ranks.txt",
			},
			Lock: &api.Lock{
				Classifier: &api.LayerClassifier{Unsure: "deny"},
			},
		}},
	}
	ws, err := checkWalledSettings(a)
	if err != nil {
		t.Fatalf("checkWalledSettings: %v", err)
	}
	rpol, err := resolveWalledPolicy(a, "cls-sess", "claude", ws)
	if err != nil {
		t.Fatalf("resolveWalledPolicy: %v", err)
	}
	cl := rpol.policy.Classifier
	if cl.Judge != "model" || cl.Endpoint != "https://judge.example/v1" || cl.Model != "haiku" ||
		cl.Key != "NEW_JUDGE_KEY" || cl.Unsure != "deny" || cl.MaxScope != "once" ||
		cl.Timeout != "10s" || cl.Rate == nil || *cl.Rate != 50 ||
		cl.RDAP == nil || !*cl.RDAP || cl.Popularity != "/var/lib/ranks.txt" {
		t.Fatalf("partial classifier override clobbered inherited fields: %+v", cl)
	}
	cfg, err := egress.ParsePolicy([]byte(rpol.policyTOML))
	if err != nil {
		t.Fatalf("ParsePolicy: %v\n%s", err, rpol.policyTOML)
	}
	if cfg.Classifier.Judge != "model" || cfg.Classifier.Key != "NEW_JUDGE_KEY" ||
		cfg.Classifier.Unsure != "deny" || cfg.Classifier.Rate != 50 || !cfg.Classifier.RDAPEnabled() {
		t.Fatalf("PolicyTOML classifier clobbered: %+v", cfg.Classifier)
	}
}

func TestCheckPolicyManifestLegacyPolicyTOMLAndSeedDecoys(t *testing.T) {
	decoysOff := false
	m := &Manifest{
		ID: "legacy-check",
		Wall: &WallRecord{
			Level:   "process",
			Preset:  "open",
			Profile: "review",
			Decoys:  &decoysOff,
			PolicyTOML: `[sandbox]
preset = "open"

[network]
unknown = "deny"
deny = ["blocked.example"]

[lock.network]
deny = ["locked.example"]
`,
		},
	}
	if dec := CheckPolicyManifest(m, api.PolicyCheckArgs{Door: string(api.DoorNet), Target: "blocked.example"}); dec.Action != "deny" {
		t.Fatalf("CheckPolicyManifest(blocked.example) = %+v, want deny from PolicyTOML", dec)
	}
	if dec := CheckPolicyManifest(m, api.PolicyCheckArgs{Door: string(api.DoorNet), Target: "locked.example"}); dec.Action != "deny" || !dec.Locked {
		t.Fatalf("CheckPolicyManifest(locked.example) = %+v, want locked deny from PolicyTOML", dec)
	}

	layers, err := seedLayersFromWall(m)
	if err != nil {
		t.Fatalf("seedLayersFromWall: %v", err)
	}
	if len(layers) != 1 || layers[0].Sandbox == nil || layers[0].Sandbox.Decoys == nil || *layers[0].Sandbox.Decoys {
		t.Fatalf("seedLayersFromWall dropped Decoys=false: %+v", layers)
	}
	if layers[0].Sandbox.Wall != "process" || layers[0].Sandbox.Profile != "review" {
		t.Fatalf("seedLayersFromWall dropped Wall/Profile: %+v", layers[0].Sandbox)
	}

	bad := &Manifest{
		ID:   "legacy-bad",
		Wall: &WallRecord{Level: "process", Preset: "open", PolicyTOML: "[network\nbroken"},
	}
	if dec := CheckPolicyManifest(bad, api.PolicyCheckArgs{Door: string(api.DoorNet), Target: "example.com"}); dec.Action != "deny" {
		t.Fatalf("CheckPolicyManifest(corrupt PolicyTOML) = %+v, want fail-closed deny", dec)
	}
}

func TestCheckPolicyManifestAddressPolicyFailureAndNonNetDoors(t *testing.T) {
	orig := newCheckAddressPolicy
	t.Cleanup(func() { newCheckAddressPolicy = orig })

	calls := 0
	newCheckAddressPolicy = func() (*grant.AddressPolicy, error) {
		calls++
		return nil, errors.New("netlink unavailable")
	}

	m := &Manifest{
		ID:   "addr-fail",
		Wall: &WallRecord{Level: "process", Preset: "open"},
		Layers: []api.Layer{{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Preset: "open"},
			Rules:   []api.Rule{{Action: "allow", Door: string(api.DoorPort), Target: "8080"}},
		}},
	}

	portDec := CheckPolicyManifest(m, api.PolicyCheckArgs{Door: string(api.DoorPort), Target: "8080"})
	if portDec.Action != "allow" {
		t.Fatalf("port check = %+v, want allow", portDec)
	}
	if calls != 0 {
		t.Fatalf("newCheckAddressPolicy called %d times for port door, want 0", calls)
	}

	netDec := CheckPolicyManifest(m, api.PolicyCheckArgs{Door: string(api.DoorNet), Target: "example.com"})
	if netDec.Action != "deny" || netDec.Rule != "range" || !strings.Contains(netDec.Reason, "netlink unavailable") {
		t.Fatalf("net check on address error = %+v, want fail-closed range deny", netDec)
	}
	if calls != 1 {
		t.Fatalf("newCheckAddressPolicy called %d times for net door, want 1", calls)
	}
}

func TestEnrichPolicySnapshotModelToolsProvenance(t *testing.T) {
	m := &Manifest{
		ID:   "tools-origin",
		Wall: &WallRecord{Level: "process", Preset: "balanced"},
		Layers: []api.Layer{{
			Kind: api.LayerAll,
			Network: &api.LayerNetwork{
				ModelTools: map[string][]string{"api.anthropic.com": {"web_search"}},
			},
		}},
	}
	live := api.PolicySnapshot{
		Rules: []api.PolicyRule{{
			ID:        "live1",
			Action:    "allow",
			Door:      string(api.DoorNet),
			Target:    "api.anthropic.com",
			Layer:     "session",
			Tools:     []string{"web_search"},
			Removable: true,
		}},
	}
	snap, err := EnrichPolicySnapshot(live, m)
	if err != nil {
		t.Fatalf("EnrichPolicySnapshot: %v", err)
	}
	if len(snap.Rules) != 1 || snap.Rules[0].Layer != "all" || snap.Rules[0].Removable {
		t.Fatalf("config model_tools rule = %+v, want Layer=all Removable=false", snap.Rules)
	}

	// Adding a session-layer tool grant keeps Layer=session and Removable=true.
	m.Layers = append(m.Layers, api.Layer{
		Kind: api.LayerSession,
		Network: &api.LayerNetwork{
			ModelTools: map[string][]string{"api.anthropic.com": {"web_fetch"}},
		},
	})
	snap, err = EnrichPolicySnapshot(live, m)
	if err != nil {
		t.Fatalf("EnrichPolicySnapshot(session override): %v", err)
	}
	if len(snap.Rules) != 1 || snap.Rules[0].Layer != "session" || !snap.Rules[0].Removable {
		t.Fatalf("session model_tools rule = %+v, want Layer=session Removable=true", snap.Rules)
	}
}

func TestEnrichPolicySnapshotAndDecisionReturnMergeError(t *testing.T) {
	m := &Manifest{
		ID:   "enrich-err",
		Wall: &WallRecord{Level: "process", Preset: "balanced"},
		Layers: []api.Layer{
			{Kind: api.LayerAll, Lock: &api.Lock{Sandbox: &api.LayerSandbox{PackageManagers: "strict"}}},
			{Kind: api.LayerSession, Sandbox: &api.LayerSandbox{PackageManagers: "off"}},
		},
	}
	if _, err := EnrichPolicySnapshot(api.PolicySnapshot{}, m); err == nil {
		t.Fatal("EnrichPolicySnapshot succeeded on lock-violating layers, want error")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "policy_locked" {
			t.Fatalf("EnrichPolicySnapshot err = %v, want policy_locked", err)
		}
	}
	if _, err := EnrichPolicyDecision(api.PolicyDecision{Action: "allow", Door: "net", Target: "example.com"}, m); err == nil {
		t.Fatal("EnrichPolicyDecision succeeded on lock-violating layers, want error")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "policy_locked" {
			t.Fatalf("EnrichPolicyDecision err = %v, want policy_locked", err)
		}
	}
}
