package egress

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestCheckGitHubGraphQLOperationVariableDefaultsAndMissingVars(t *testing.T) {
	eng, err := NewEngine(Config{
		Session:   "box/sess1",
		SessionID: "sess1",
		Sandbox:   SandboxConfig{Preset: PresetBalanced},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	s := eng.snap.Load()
	svc, ok := s.matchService("api.github.com")
	if !ok {
		t.Fatal("missing built-in github service")
	}
	branchPrefix := eng.SessionBranchPrefix()
	refPrefix := eng.SessionRefPrefix()

	t.Run("defaulted_allowed_ref_succeeds", func(t *testing.T) {
		query := fmt.Sprintf(`mutation($ref: String! = "refs/heads/%s/sess1/feat") { createRef(input: {repositoryId: "r1", name: $ref, oid: "1111"}) { ref { name } } }`, brand.Name)
		body, _ := json.Marshal(map[string]any{"query": query, "variables": map[string]any{}})
		if err := checkGitHubGraphQL(body, svc.graphqlDenies, branchPrefix, refPrefix); err != nil {
			t.Fatalf("defaulted allowed ref failed: %v", err)
		}
	})

	t.Run("defaulted_forbidden_ref_refused", func(t *testing.T) {
		query := `mutation($ref: String! = "refs/heads/main") { createRef(input: {repositoryId: "r1", name: $ref, oid: "1111"}) { ref { name } } }`
		body, _ := json.Marshal(map[string]any{"query": query, "variables": map[string]any{}})
		if err := checkGitHubGraphQL(body, svc.graphqlDenies, branchPrefix, refPrefix); err == nil {
			t.Fatal("defaulted refs/heads/main unexpectedly allowed")
		}
	})

	t.Run("supplied_variable_overrides_default", func(t *testing.T) {
		query := fmt.Sprintf(`mutation($ref: String! = "refs/heads/%s/sess1/feat") { createRef(input: {repositoryId: "r1", name: $ref, oid: "1111"}) { ref { name } } }`, brand.Name)
		body, _ := json.Marshal(map[string]any{"query": query, "variables": map[string]any{"ref": "refs/heads/main"}})
		if err := checkGitHubGraphQL(body, svc.graphqlDenies, branchPrefix, refPrefix); err == nil {
			t.Fatal("supplied refs/heads/main overriding safe default was unexpectedly allowed")
		}
	})

	t.Run("missing_variable_without_default_fails_closed", func(t *testing.T) {
		query := fmt.Sprintf(`mutation($fc: FileChanges) { createCommitOnBranch(input: {branch: {branchName: "%s/sess1/feat"}, fileChanges: $fc}) { commit { oid } } }`, brand.Name)
		body, _ := json.Marshal(map[string]any{"query": query, "variables": map[string]any{}})
		if err := checkGitHubGraphQL(body, svc.graphqlDenies, branchPrefix, refPrefix); err == nil {
			t.Fatal("missing variable $fc without default unexpectedly allowed")
		}
	})

	t.Run("defaulted_workflow_file_change_refused", func(t *testing.T) {
		query := fmt.Sprintf(`mutation($fc: FileChanges = {additions: [{path: ".github/workflows/ci.yml", contents: "e30="}]}) { createCommitOnBranch(input: {branch: {branchName: "%s/sess1/feat"}, fileChanges: $fc}) { commit { oid } } }`, brand.Name)
		body, _ := json.Marshal(map[string]any{"query": query, "variables": map[string]any{}})
		if err := checkGitHubGraphQL(body, svc.graphqlDenies, branchPrefix, refPrefix); err == nil {
			t.Fatal("defaulted .github workflow edit unexpectedly allowed")
		}
	})
}
