package cli

import (
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestAgentFolderRepoOriginAndClassifier(t *testing.T) {
	settings := client.Settings{
		Repos: map[string]client.PolicyLayer{
			"github.com/acme/*": {
				Network: client.PolicyNetwork{Unknown: "classify"},
				Classifier: &client.ClassifierSettings{
					Judge:    "model",
					Endpoint: "http://127.0.0.1:11434/v1",
					Model:    "qwen2.5:7b",
					Key:      "ORG_JUDGE_KEY",
				},
			},
			"github.com/acme/api": {
				Classifier: &client.ClassifierSettings{
					Key: "API_JUDGE_KEY",
				},
			},
		},
	}

	for _, tc := range []struct {
		rawOrigin string
		wantRepo  string
		wantKey   string
	}{
		{rawOrigin: "git@github.com:acme/api.git", wantRepo: "github.com/acme/api", wantKey: "API_JUDGE_KEY"},
		{rawOrigin: "https://github.com/acme/api.git", wantRepo: "github.com/acme/api", wantKey: "API_JUDGE_KEY"},
		{rawOrigin: "git@github.com:acme/web.git", wantRepo: "github.com/acme/web", wantKey: "ORG_JUDGE_KEY"},
	} {
		plan := &localMirrorPlan{
			Prep: &preparedNewP114{
				seeds: &client.PreparedSeeds{
					Items: []client.PreparedSeed{{Origin: tc.rawOrigin}},
				},
			},
		}
		gotRepo := agentFolderRepoOrigin(plan)
		if gotRepo != tc.wantRepo {
			t.Fatalf("agentFolderRepoOrigin(%q) = %q, want %q", tc.rawOrigin, gotRepo, tc.wantRepo)
		}
		unknown, cfg := resolveAgentFolderClassifier(settings, gotRepo)
		if unknown != "classify" || cfg == nil || cfg.Judge != "model" || cfg.Key != tc.wantKey {
			t.Fatalf("resolveAgentFolderClassifier(%q) = (%q, %+v), want classify key=%q", gotRepo, unknown, cfg, tc.wantKey)
		}
	}
}
