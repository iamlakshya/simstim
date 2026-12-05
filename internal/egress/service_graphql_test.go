package egress

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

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

func TestCheckGitHubGraphQLFragmentDAGAndCaps(t *testing.T) {
	svcs, err := builtinServices()
	if err != nil {
		t.Fatalf("builtinServices: %v", err)
	}
	var rules map[string]graphqlRule
	for _, svc := range svcs {
		if svc.name == "github" {
			rules = svc.graphqlDenies
			break
		}
	}
	if len(rules) == 0 {
		t.Fatalf("missing github graphql rules")
	}
	wrap := func(query string) []byte {
		b, err := json.Marshal(map[string]any{"query": query})
		if err != nil {
			t.Fatalf("marshal query: %v", err)
		}
		return b
	}

	// Build a 30-level diamond fragment DAG (~2^30 expanded paths) — without
	// memoisation this hangs; with 3-colour DFS it finishes in milliseconds.
	buildDAG := func(levels int, leafBody string) string {
		var sb strings.Builder
		sb.WriteString("mutation { ...F0 }\n")
		for i := range levels {
			fmt.Fprintf(&sb, "fragment F%d on Mutation { ...F%d ...F%d }\n", i, i+1, i+1)
		}
		fmt.Fprintf(&sb, "fragment F%d on Mutation { %s }\n", levels, leafBody)
		return sb.String()
	}

	t.Run("safe_30_level_dag_fast", func(t *testing.T) {
		start := time.Now()
		err := checkGitHubGraphQL(wrap(buildDAG(30, `addComment(input: {subjectId: "I_1", body: "hi"}) { clientMutationId }`)), rules, "p/s/", "refs/heads/p/s/")
		if err != nil {
			t.Fatalf("safe DAG rejected: %v", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("safe 30-level DAG took %v, want < 1s", elapsed)
		}
	})

	t.Run("forbidden_mutation_in_30_level_dag_fast", func(t *testing.T) {
		start := time.Now()
		err := checkGitHubGraphQL(wrap(buildDAG(30, `deleteRef(input: {refId: "R_1"}) { clientMutationId }`)), rules, "p/s/", "refs/heads/p/s/")
		if err == nil {
			t.Fatalf("expected forbidden mutation in DAG to be refused")
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("forbidden 30-level DAG took %v, want < 1s", elapsed)
		}
	})

	t.Run("cyclic_fragments_refused", func(t *testing.T) {
		q := `mutation { ...A } fragment A on Mutation { ...B } fragment B on Mutation { ...A }`
		err := checkGitHubGraphQL(wrap(q), rules, "p/s/", "refs/heads/p/s/")
		if err == nil || !strings.Contains(err.Error(), "cyclic") {
			t.Fatalf("cyclic fragments err = %v, want cyclic error", err)
		}
	})

	t.Run("duplicate_fragments_refused", func(t *testing.T) {
		q := `mutation { ...A } fragment A on Mutation { __typename } fragment A on Mutation { deleteRef(input: {refId: "R"}) { clientMutationId } }`
		err := checkGitHubGraphQL(wrap(q), rules, "p/s/", "refs/heads/p/s/")
		if err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("duplicate fragments err = %v, want duplicate error", err)
		}
	})

	t.Run("selection_cap_refused", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString("mutation { ")
		for range maxGraphQLSelections + 5 {
			sb.WriteString("__typename ")
		}
		sb.WriteString("}")
		err := checkGitHubGraphQL(wrap(sb.String()), rules, "p/s/", "refs/heads/p/s/")
		if err == nil || !strings.Contains(err.Error(), "maximum selection count") {
			t.Fatalf("selection cap err = %v, want maximum selection count error", err)
		}
	})

	t.Run("depth_cap_refused", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString("mutation { ")
		for range maxGraphQLDepth + 5 {
			sb.WriteString("... on Mutation { ")
		}
		sb.WriteString("__typename ")
		for range maxGraphQLDepth + 5 {
			sb.WriteString("} ")
		}
		sb.WriteString("}")
		err := checkGitHubGraphQL(wrap(sb.String()), rules, "p/s/", "refs/heads/p/s/")
		if err == nil || !strings.Contains(err.Error(), "maximum fragment depth") {
			t.Fatalf("depth cap err = %v, want maximum fragment depth error", err)
		}
	})
}
