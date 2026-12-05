package host

import (
	"slices"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
)

func TestClassifierWalledSettingsAndSecretIsolation(t *testing.T) {
	t.Parallel()

	rdapFalse := false
	ws, err := checkWalledSettings(NewArgs{
		Wall:           "process",
		Preset:         "locked",
		NetworkUnknown: "classify",
		Classifier: &api.ClassifierConfig{
			Judge:    "model",
			Endpoint: "http://127.0.0.1:11434/v1",
			Model:    "qwen2.5:7b",
			Key:      "JUDGE_ONLY_KEY",
			Unsure:   "deny",
			MaxScope: "once",
			Timeout:  "5s",
			Rate:     15,
			RDAP:     &rdapFalse,
		},
	})
	if err != nil {
		t.Fatalf("checkWalledSettings: %v", err)
	}
	policyTOML := buildSessionPolicyTOML("locked", ws)
	parsed, err := egress.ParsePolicy([]byte(policyTOML))
	if err != nil {
		t.Fatalf("egress.ParsePolicy(%s): %v", policyTOML, err)
	}
	if parsed.Network.Unknown != egress.UnknownClassify {
		t.Fatalf("parsed.Network.Unknown = %q, want classify", parsed.Network.Unknown)
	}
	if parsed.Classifier.Judge != "model" || parsed.Classifier.Model != "qwen2.5:7b" ||
		parsed.Classifier.Key != "JUDGE_ONLY_KEY" || parsed.Classifier.Rate != 15 {
		t.Fatalf("unexpected parsed classifier: %+v", parsed.Classifier)
	}

	// Classifier-only secret must not fail with secret_unbound and must NEVER enter ExposedSecrets.
	claude, ok := agents.Find("claude")
	if !ok {
		t.Fatal("claude agent missing from table")
	}
	bound, exposed, sshKeys, err := resolveProcessSecrets(
		claude, true,
		[]string{"ANTHROPIC_API_KEY", "JUDGE_ONLY_KEY"},
		nil, nil, "JUDGE_ONLY_KEY",
	)
	if err != nil {
		t.Fatalf("resolveProcessSecrets: %v", err)
	}
	if len(bound) != 1 || bound[0].Name != "ANTHROPIC_API_KEY" {
		t.Fatalf("bound = %+v, want only ANTHROPIC_API_KEY", bound)
	}
	if slices.Contains(exposed, "JUDGE_ONLY_KEY") || len(exposed) != 0 || len(sshKeys) != 0 {
		t.Fatalf("JUDGE_ONLY_KEY must never enter exposed=%v sshKeys=%v", exposed, sshKeys)
	}

	// Deferred start (used by `run <agent>` mirrored sessions) must also
	// accept the classifier-only secret without rejecting it as unbound or
	// exposing it to the sandbox.
	m := &Manifest{
		Agent: AgentInfo{Kind: "claude"},
		Wall: &WallRecord{
			Level:         api.LevelProcess,
			Driver:        "process",
			ClassifierKey: "JUDGE_ONLY_KEY",
		},
	}
	if err := applyDeferredSecrets(m, []string{"ANTHROPIC_API_KEY", "JUDGE_ONLY_KEY"}, api.SessionStartArgs{}); err != nil {
		t.Fatalf("applyDeferredSecrets: %v", err)
	}
	if len(m.Wall.BoundSecrets) != 1 || m.Wall.BoundSecrets[0].Name != "ANTHROPIC_API_KEY" {
		t.Fatalf("deferred BoundSecrets = %+v, want only ANTHROPIC_API_KEY", m.Wall.BoundSecrets)
	}
	if slices.Contains(m.Wall.ExposedSecrets, "JUDGE_ONLY_KEY") || len(m.Wall.ExposedSecrets) != 0 {
		t.Fatalf("deferred ExposedSecrets = %v, must not expose JUDGE_ONLY_KEY", m.Wall.ExposedSecrets)
	}
}
