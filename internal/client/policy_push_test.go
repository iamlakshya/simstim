package client

import (
	"slices"
	"testing"
)

func TestApplyPolicyLayersMergesPushAndModelTools(t *testing.T) {
	s := DefaultSettings()
	s.Network.Push = []string{"https://github.com/acme/base.git"}
	s.Network.ModelTools = map[string][]string{
		"api.anthropic.com": {"web_search"},
	}
	s.Repos = map[string]PolicyLayer{
		"github.com/acme/app": {
			Network: PolicyNetwork{
				Push: []string{"github.com/acme/app"},
				ModelTools: map[string][]string{
					"api.anthropic.com": {"web_fetch"},
				},
			},
		},
	}
	s.Profiles = map[string]PolicyLayer{
		"dev": {
			Network: PolicyNetwork{
				Push: []string{"gitlab.com/team/dev"},
				ModelTools: map[string][]string{
					"api.openai.com": {"code_execution"},
				},
			},
		},
	}

	got, err := applyPolicyLayers(NewArgs{
		Wall:    "process",
		Repo:    "github.com/acme/app",
		Profile: "dev",
	}, s)
	if err != nil {
		t.Fatalf("applyPolicyLayers: %v", err)
	}
	wantPush := []string{"github.com/acme/base", "github.com/acme/app", "gitlab.com/team/dev"}
	if !slices.Equal(got.NetworkPush, wantPush) {
		t.Fatalf("NetworkPush = %v, want %v", got.NetworkPush, wantPush)
	}
	if !slices.Contains(got.NetworkModelTools["api.anthropic.com"], "web_search") ||
		!slices.Contains(got.NetworkModelTools["api.anthropic.com"], "web_fetch") {
		t.Fatalf("api.anthropic.com model_tools = %v, want web_search and web_fetch", got.NetworkModelTools["api.anthropic.com"])
	}
	if !slices.Equal(got.NetworkModelTools["api.openai.com"], []string{"code_execution"}) {
		t.Fatalf("api.openai.com model_tools = %v, want [code_execution]", got.NetworkModelTools["api.openai.com"])
	}
}
