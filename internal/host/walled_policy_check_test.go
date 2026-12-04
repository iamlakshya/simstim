package host

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/grant"
)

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

func TestCheckPolicyManifestLegacyPolicyTOMLAndSeedDecoys(t *testing.T) {
	decoysOff := false
	keepMemOff := false
	cp3 := 3
	m := &Manifest{
		ID: "legacy-check",
		Wall: &WallRecord{
			Level:          "microvm",
			Preset:         "open",
			Profile:        "review",
			System:         "keep",
			Sudo:           true,
			Docker:         true,
			Checkpoints:    &cp3,
			IdleStop:       "30m",
			IdleKeepMemory: &keepMemOff,
			Decoys:         &decoysOff,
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
	sb := layers[0].Sandbox
	if sb.Wall != "microvm" || sb.Profile != "review" || sb.System != "keep" ||
		sb.Sudo == nil || !*sb.Sudo || sb.Docker == nil || !*sb.Docker ||
		sb.Checkpoints == nil || *sb.Checkpoints != 3 ||
		sb.IdleStop != "30m" || sb.IdleKeepMemory == nil || *sb.IdleKeepMemory {
		t.Fatalf("seedLayersFromWall dropped microvm/idle sandbox fields: %+v", sb)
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
