package host

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/proto"
)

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
		{
			name: "idle_stop_locked",
			args: NewArgs{
				Wall:     "microvm",
				IdleStop: "never",
				Layers: []api.Layer{{
					Kind: api.LayerAll,
					Lock: &api.Lock{Sandbox: &api.LayerSandbox{IdleStop: "30m"}},
				}},
			},
		},
		{
			name: "idle_keep_memory_locked",
			args: NewArgs{
				Wall:           "microvm",
				IdleKeepMemory: &tr,
				Layers: []api.Layer{{
					Kind: api.LayerAll,
					Lock: &api.Lock{Sandbox: &api.LayerSandbox{IdleKeepMemory: &f}},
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
				Sudo:           &tr,
				Docker:         &tr,
				System:         "keep",
				Checkpoints:    &cp3,
				IdleStop:       "45m",
				IdleKeepMemory: &f,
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
		sb.System != "keep" || sb.Checkpoints == nil || *sb.Checkpoints != 3 ||
		rpol.idleStop != "45m" || rpol.idleKeepMemory == nil || *rpol.idleKeepMemory {
		t.Fatalf("inherited microVM sandbox fields lost: sb=%+v idleStop=%q idleKeepMemory=%v", sb, rpol.idleStop, rpol.idleKeepMemory)
	}

	// Unlocked flat overrides merge into the session layer.
	ovArgs := NewArgs{
		Wall:           "microvm",
		Sudo:           true,
		Docker:         true,
		KeepSystem:     true,
		Checkpoints:    &cp0,
		IdleStop:       "never",
		IdleKeepMemory: &tr,
		Layers: []api.Layer{{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{IdleStop: "45m", IdleKeepMemory: &f},
		}},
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
		sb.System != "keep" || sb.Checkpoints == nil || *sb.Checkpoints != 0 ||
		rpol.idleStop != "" || rpol.idleKeepMemory == nil || !*rpol.idleKeepMemory {
		t.Fatalf("flat microVM sandbox overrides lost: sb=%+v idleStop=%q idleKeepMemory=%v", sb, rpol.idleStop, rpol.idleKeepMemory)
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

	// Temporary (--for / --once) session rules must not hijack provenance of a
	// permanent lower-layer rule in either snapshot or decision enrichment.
	future := time.Now().UTC().Add(time.Hour)
	mTemp := &Manifest{
		ID:   "temp-origin",
		Wall: &WallRecord{Level: "process", Preset: "balanced"},
		Layers: []api.Layer{
			{
				Kind:    api.LayerAll,
				Network: &api.LayerNetwork{Allow: []string{"api.example.com"}},
			},
			{
				Kind: api.LayerSession,
				Rules: []api.Rule{
					{Action: "allow", Door: string(api.DoorNet), Target: "api.example.com", Layer: api.LayerSession, ExpiresAt: &future},
					{Action: "allow", Door: string(api.DoorNet), Target: "api.example.com", Layer: api.LayerSession, Once: true},
				},
			},
		},
	}
	permSnap, err := EnrichPolicySnapshot(api.PolicySnapshot{
		Rules: []api.PolicyRule{{
			ID:        "live-perm",
			Action:    "allow",
			Door:      string(api.DoorNet),
			Target:    "api.example.com",
			Layer:     "session",
			Removable: true,
		}},
	}, mTemp)
	if err != nil {
		t.Fatalf("EnrichPolicySnapshot(temp overlap): %v", err)
	}
	if len(permSnap.Rules) != 1 || permSnap.Rules[0].Layer != "all" || permSnap.Rules[0].Removable {
		t.Fatalf("permanent rule hijacked by temporary rule in snapshot: %+v", permSnap.Rules)
	}
	permDec, err := EnrichPolicyDecision(api.PolicyDecision{
		Action: "allow",
		Door:   string(api.DoorNet),
		Target: "api.example.com",
		Rule:   "api.example.com",
		Layer:  "session",
	}, mTemp)
	if err != nil {
		t.Fatalf("EnrichPolicyDecision(temp overlap): %v", err)
	}
	if permDec.Layer != "all" {
		t.Fatalf("permanent rule hijacked by temporary rule in decision: %+v", permDec)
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
	if _, err := PolicySnapshotFromManifest(m); err == nil {
		t.Fatal("PolicySnapshotFromManifest succeeded on lock-violating layers, want error")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "policy_locked" {
			t.Fatalf("PolicySnapshotFromManifest err = %v, want policy_locked", err)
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
