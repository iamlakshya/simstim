package egress

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestGitHubServiceRepoNamedContentsOrGitRefs(t *testing.T) {
	eng, err := NewEngine(Config{
		Session:   "box/sess1",
		SessionID: "sess1",
		Sandbox:   SandboxConfig{Preset: PresetBalanced},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	branch := brand.Name + "/sess1/feat"
	body := []byte(fmt.Sprintf(`{"branch":%q,"message":"ci","content":"e30="}`, branch))

	// Repo named "contents" writing to .github/workflows must be caught directly
	// by checkGitHubContentsWrite, not bypassed by strings.Cut("/contents/").
	sdec := eng.checkGitHubContentsWrite(
		"api.github.com", 443, http.MethodPut,
		"/repos/alice/contents/contents/.github/workflows/ci.yml",
		body, eng.SessionBranchPrefix(),
	)
	if sdec.Allowed || !strings.Contains(sdec.Why, ".github") {
		t.Fatalf("checkGitHubContentsWrite on repo named contents = %+v, want deny mentioning .github", sdec)
	}

	// Repo named "contents" writing a normal file on the session branch must be allowed.
	okDec := eng.checkGitHubContentsWrite(
		"api.github.com", 443, http.MethodPut,
		"/repos/alice/contents/contents/README.md",
		body, eng.SessionBranchPrefix(),
	)
	if !okDec.Allowed {
		t.Fatalf("checkGitHubContentsWrite normal file on repo named contents = %+v, want allow", okDec)
	}

	// Owner "git" / repo "refs": PATCH/DELETE on session branch ref must succeed.
	refPath := fmt.Sprintf("/repos/git/refs/git/refs/heads/%s/sess1/feat", brand.Name)
	patchDec := eng.CheckServiceRequest("api.github.com", 443, http.MethodPatch, refPath, nil)
	if !patchDec.Allowed {
		t.Fatalf("PATCH %s = %+v, want allow", refPath, patchDec)
	}
	delDec := eng.CheckServiceRequest("api.github.com", 443, http.MethodDelete, refPath, nil)
	if !delDec.Allowed {
		t.Fatalf("DELETE %s = %+v, want allow", refPath, delDec)
	}

	// Owner "git" / repo "refs": PATCH on main must still be refused.
	mainRefPath := "/repos/git/refs/git/refs/heads/main"
	mainDec := eng.CheckServiceRequest("api.github.com", 443, http.MethodPatch, mainRefPath, nil)
	if mainDec.Allowed {
		t.Fatalf("PATCH %s = %+v, want deny", mainRefPath, mainDec)
	}
}

func TestServiceRulesGitHubRESTAndGraphQL(t *testing.T) {
	const sessID = "abc23456"
	branchPrefix := brand.Name + "/" + sessID + "/"
	refPrefix := "refs/heads/" + branchPrefix

	h := newInterceptHarness(t, Config{
		Session:   "devbox/work",
		SessionID: sessID,
		Sandbox:   SandboxConfig{Preset: PresetBalanced},
	}, true)
	client := h.client(t, false)

	doReq := func(method, rawURL, body string) (int, string) {
		t.Helper()
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, rawURL, bodyReader)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, rawURL, err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}

	gqlJSON := func(query string, vars map[string]any) string {
		doc := map[string]any{"query": query}
		if vars != nil {
			doc["variables"] = vars
		}
		b, _ := json.Marshal(doc)
		return string(b)
	}

	refusedCases := []struct {
		name   string
		method string
		url    string
		body   string
	}{
		{"create_user_repo", http.MethodPost, "https://api.github.com/user/repos", `{"name":"leak"}`},
		{"create_org_repo", http.MethodPost, "https://api.github.com/orgs/acme/repos", `{"name":"leak"}`},
		{"fork_repo", http.MethodPost, "https://api.github.com/repos/acme/app/forks", `{}`},
		{"delete_repo", http.MethodDelete, "https://api.github.com/repos/acme/app", ``},
		{"patch_private_false", http.MethodPatch, "https://api.github.com/repos/acme/app", `{"private":false}`},
		{"patch_visibility_public", http.MethodPatch, "https://api.github.com/repos/acme/app", `{"visibility":"public"}`},
		{"patch_default_branch", http.MethodPatch, "https://api.github.com/repos/acme/app", `{"default_branch":"evil"}`},
		{"patch_bad_json", http.MethodPatch, "https://api.github.com/repos/acme/app", `not-json`},
		{"create_gist", http.MethodPost, "https://api.github.com/gists", `{"public":true}`},
		{"edit_workflow_file", http.MethodPut, "https://api.github.com/repos/acme/app/contents/.github/workflows/ci.yml", fmt.Sprintf(`{"branch":%q,"content":"eA=="}`, branchPrefix+"fix")},
		{"edit_dotgithub_root", http.MethodPut, "https://api.github.com/repos/acme/app/contents/.github", fmt.Sprintf(`{"branch":%q,"content":"eA=="}`, branchPrefix+"fix")},
		{"delete_workflow_file", http.MethodDelete, "https://api.github.com/repos/acme/app/contents/.github/CODEOWNERS", fmt.Sprintf(`{"branch":%q}`, branchPrefix+"fix")},
		{"runner_reg_token", http.MethodPost, "https://api.github.com/repos/acme/app/actions/runners/registration-token", `{}`},
		{"org_runner_reg_token", http.MethodPost, "https://api.github.com/orgs/acme/actions/runners/registration-token", `{}`},
		{"add_collaborator", http.MethodPut, "https://api.github.com/repos/acme/app/collaborators/mallory", `{}`},
		{"merge_branch_rest", http.MethodPost, "https://api.github.com/repos/acme/app/merges", `{"base":"main","head":"fix"}`},
		{"merge_pr_rest", http.MethodPut, "https://api.github.com/repos/acme/app/pulls/7/merge", `{}`},
		{"rename_branch_rest", http.MethodPost, "https://api.github.com/repos/acme/app/branches/main/rename", `{"new_name":"old"}`},
		{"contents_missing_branch", http.MethodPut, "https://api.github.com/repos/acme/app/contents/README.md", `{"content":"eA=="}`},
		{"contents_main_branch", http.MethodPut, "https://api.github.com/repos/acme/app/contents/README.md", `{"branch":"main","content":"eA=="}`},
		{"create_ref_main", http.MethodPost, "https://api.github.com/repos/acme/app/git/refs", `{"ref":"refs/heads/main","sha":"1111111111111111111111111111111111111111"}`},
		{"patch_ref_main", http.MethodPatch, "https://api.github.com/repos/acme/app/git/refs/heads/main", `{"sha":"1111111111111111111111111111111111111111"}`},
		{"delete_ref_main", http.MethodDelete, "https://api.github.com/repos/acme/app/git/refs/heads/main", ``},
		{"mint_app_token", http.MethodPost, "https://api.github.com/app/installations/42/access_tokens", `{}`},
		{"add_ssh_key", http.MethodPost, "https://api.github.com/user/keys", `{"key":"ssh-ed25519 AAAA"}`},

		// GraphQL mutations refused (inline, variables, fragments, invalid syntax).
		{"gql_create_repo", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation { createRepository(input: {name: "x", visibility: PUBLIC}) { repository { id } } }`, nil)},
		{"gql_merge_pr", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation { mergePullRequest(input: {pullRequestId: "PR_1"}) { clientMutationId } }`, nil)},
		{"gql_merge_branch", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation { mergeBranch(input: {repositoryId: "R", base: "main", head: "x"}) { mergeCommit { oid } } }`, nil)},
		{"gql_update_repo_visibility", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation($in: UpdateRepositoryInput!) { updateRepository(input: $in) { repository { id } } }`, map[string]any{"in": map[string]any{"repositoryId": "R", "visibility": "PUBLIC"}})},
		{"gql_commit_main_inline", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation { createCommitOnBranch(input: {branch: {branchName: "main"}, expectedHeadOid: "abc"}) { commit { oid } } }`, nil)},
		{"gql_commit_main_vars", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation($b: String!) { createCommitOnBranch(input: {branch: {branchName: $b}}) { commit { oid } } }`, map[string]any{"b": "main"})},
		{"gql_commit_fragment_spread", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation { ...M } fragment M on Mutation { mergePullRequest(input: {pullRequestId: "1"}) { clientMutationId } }`, nil)},
		{"gql_commit_workflow_on_session_branch", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation($in: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $in) { commit { oid } } }`, map[string]any{
			"in": map[string]any{
				"branch": map[string]any{"branchName": branchPrefix + "fix"},
				"fileChanges": map[string]any{
					"additions": []any{map[string]any{"path": ".github/workflows/pwn.yml", "contents": "eA=="}},
				},
			},
		})},
		{"gql_create_ref_tag", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation { createRef(input: {name: "refs/tags/v1.0.0", oid: "1111111111111111111111111111111111111111"}) { ref { id } } }`, nil)},
		{"gql_update_refs_main", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation($in: UpdateRefsInput!) { updateRefs(input: $in) { clientMutationId } }`, map[string]any{
			"in": map[string]any{
				"refUpdates": []any{map[string]any{"name": "refs/heads/main", "afterOid": strings.Repeat("1", 40)}},
			},
		})},
		{"gql_update_refs_delete_zero_oid", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation($in: UpdateRefsInput!) { updateRefs(input: $in) { clientMutationId } }`, map[string]any{
			"in": map[string]any{
				"refUpdates": []any{map[string]any{"name": refPrefix + "fix", "afterOid": strings.Repeat("0", 40)}},
			},
		})},
		{"gql_update_ref_opaque", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation { updateRef(input: {refId: "REF_123", oid: "1111111111111111111111111111111111111111"}) { ref { id } } }`, nil)},
		{"gql_delete_ref", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation { deleteRef(input: {refId: "REF_123"}) { clientMutationId } }`, nil)},
		{"gql_unparseable_syntax", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation { broken(`, nil)},
		{"gql_invalid_json", http.MethodPost, "https://api.github.com/graphql", `{not json`},
		{"gql_empty_body", http.MethodPost, "https://api.github.com/graphql", ``},
	}

	for _, tc := range refusedCases {
		t.Run("refuse_"+tc.name, func(t *testing.T) {
			before := h.upstreamHits.Load()
			code, body := doReq(tc.method, tc.url, tc.body)
			if code != http.StatusForbidden {
				t.Fatalf("%s: status = %d, want 403; body=%q", tc.name, code, body)
			}
			if !strings.Contains(body, "Try:") {
				t.Errorf("%s: refusal body missing Try: hint: %q", tc.name, body)
			}
			if got := h.upstreamHits.Load(); got != before {
				t.Fatalf("%s: upstream was dialled (%d -> %d) on refused request", tc.name, before, got)
			}
		})
	}

	allowedCases := []struct {
		name   string
		method string
		url    string
		body   string
	}{
		{"get_repo", http.MethodGet, "https://api.github.com/repos/acme/app", ""},
		{"create_pr", http.MethodPost, "https://api.github.com/repos/acme/app/pulls", `{"title":"fix","head":"branch","base":"main"}`},
		{"patch_description_only", http.MethodPatch, "https://api.github.com/repos/acme/app", `{"description":"safe"}`},
		{"contents_session_branch", http.MethodPut, "https://api.github.com/repos/acme/app/contents/README.md", fmt.Sprintf(`{"branch":%q,"content":"eA=="}`, branchPrefix+"fix")},
		{"create_ref_session", http.MethodPost, "https://api.github.com/repos/acme/app/git/refs", fmt.Sprintf(`{"ref":%q,"sha":"%s"}`, refPrefix+"fix", strings.Repeat("1", 40))},
		{"patch_ref_session", http.MethodPatch, "https://api.github.com/repos/acme/app/git/refs/heads/" + branchPrefix + "fix", fmt.Sprintf(`{"sha":"%s"}`, strings.Repeat("2", 40))},
		{"gql_query_readonly", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`query { viewer { login } }`, nil)},
		{"gql_update_repo_desc", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation($in: UpdateRepositoryInput!) { updateRepository(input: $in) { repository { id } } }`, map[string]any{"in": map[string]any{"repositoryId": "R", "description": "ok"}})},
		{"gql_commit_session_branch", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation($in: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $in) { commit { oid } } }`, map[string]any{
			"in": map[string]any{
				"branch": map[string]any{"branchName": branchPrefix + "fix"},
				"fileChanges": map[string]any{
					"additions": []any{map[string]any{"path": "src/main.go", "contents": "eA=="}},
				},
			},
		})},
		{"gql_create_ref_session", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation($n: String!) { createRef(input: {name: $n, oid: "1111111111111111111111111111111111111111"}) { ref { id } } }`, map[string]any{"n": refPrefix + "fix"})},
		{"gql_update_refs_session", http.MethodPost, "https://api.github.com/graphql", gqlJSON(`mutation($in: UpdateRefsInput!) { updateRefs(input: $in) { clientMutationId } }`, map[string]any{
			"in": map[string]any{
				"refUpdates": []any{map[string]any{"name": refPrefix + "fix", "afterOid": strings.Repeat("2", 40)}},
			},
		})},
	}

	for _, tc := range allowedCases {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			before := h.upstreamHits.Load()
			code, body := doReq(tc.method, tc.url, tc.body)
			if code != http.StatusOK {
				t.Fatalf("%s: status = %d, want 200; body=%q", tc.name, code, body)
			}
			if got := h.upstreamHits.Load(); got != before+1 {
				t.Fatalf("%s: upstream hits = %d, want %d", tc.name, got, before+1)
			}
		})
	}
}
