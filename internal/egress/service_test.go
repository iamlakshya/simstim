package egress

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/redact"
)

func TestEmbeddedServiceRulesHaveSources(t *testing.T) {
	svcs, err := builtinServices()
	if err != nil {
		t.Fatalf("builtinServices: %v", err)
	}
	if len(svcs) != len(embeddedServiceFiles) {
		t.Fatalf("loaded %d service files, want %d", len(svcs), len(embeddedServiceFiles))
	}
	for _, file := range embeddedServiceFiles {
		raw, rerr := rulesFS.ReadFile(file)
		if rerr != nil {
			t.Fatalf("read %s: %v", file, rerr)
		}
		var sf serviceRuleFile
		if err := toml.Unmarshal(raw, &sf); err != nil {
			t.Fatalf("decode %s: %v", file, err)
		}
		if sf.Name == "" || len(sf.Hosts) == 0 {
			t.Fatalf("%s missing name or hosts", file)
		}
		for _, e := range sf.Entries {
			if !strings.HasPrefix(e.Source, "https://") {
				t.Errorf("%s entry %q missing https source: %q", file, e.Host, e.Source)
			}
		}
		for _, d := range sf.Denies {
			if !strings.HasPrefix(d.Source, "https://") {
				t.Errorf("%s deny %s %s missing https source: %q", file, d.Method, d.Path, d.Source)
			}
		}
		for _, d := range sf.MintDenies {
			if !strings.HasPrefix(d.Source, "https://") {
				t.Errorf("%s mint_deny %s %s missing https source: %q", file, d.Method, d.Path, d.Source)
			}
		}
		for _, g := range sf.GraphQLDenies {
			if !strings.HasPrefix(g.Source, "https://") {
				t.Errorf("%s graphql_deny %s missing https source: %q", file, g.Mutation, g.Source)
			}
		}
	}

	pats, err := redact.Patterns()
	if err != nil {
		t.Fatalf("redact.Patterns: %v", err)
	}
	if len(pats) < 10 {
		t.Fatalf("expected >= 10 embedded secret patterns, got %d", len(pats))
	}
	for _, p := range pats {
		if !strings.HasPrefix(p.Source, "https://") {
			t.Errorf("secret pattern %q missing https source: %q", p.ID, p.Source)
		}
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

func TestServiceRulesGitReceivePackPushDoorAndUploadBudget(t *testing.T) {
	const sessID = "psh23456"
	refPrefix := "refs/heads/" + brand.Name + "/" + sessID + "/"
	zero := strings.Repeat("0", 40)
	shaA := strings.Repeat("a", 40)
	shaB := strings.Repeat("b", 40)

	// Set a tiny upload budget (1K) so we prove granted pushes bypass
	// network.upload_budget (spec 7.2) while non-push uploads are still capped.
	h := newInterceptHarness(t, Config{
		Session:   "devbox/push",
		SessionID: sessID,
		Sandbox:   SandboxConfig{Preset: PresetBalanced},
		Network:   NetworkConfig{UploadBudget: "1K"},
	}, true)
	client := h.client(t, false)

	postPush := func(rawURL string, payload []byte, useGzip bool) (int, string) {
		t.Helper()
		var body io.Reader = bytes.NewReader(payload)
		if useGzip {
			var gz bytes.Buffer
			gw := gzip.NewWriter(&gz)
			_, _ = gw.Write(payload)
			_ = gw.Close()
			body = bytes.NewReader(gz.Bytes())
		}
		req, err := http.NewRequest(http.MethodPost, rawURL, body)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
		if useGzip {
			req.Header.Set("Content-Encoding", "gzip")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", rawURL, err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}

	sessionPushBody := makeReceivePackBody([]string{
		zero + " " + shaA + " " + refPrefix + "fix\x00report-status\n",
	}, bytes.Repeat([]byte("P"), 2048)) // > 1K upload budget!

	// 1. Without a push grant, even a session branch push is refused.
	code, body := postPush("https://github.com/acme/app.git/git-receive-pack", sessionPushBody, false)
	if code != http.StatusForbidden || !strings.Contains(body, "policy allow push github.com/acme/app") {
		t.Fatalf("ungranted push = %d %q, want 403 with push grant hint", code, body)
	}
	if h.upstreamHits.Load() != 0 {
		t.Fatalf("ungranted push reached upstream")
	}

	// 2. Grant push for github.com/acme/app live.
	if err := h.engine.AllowPush("github.com/acme/app"); err != nil {
		t.Fatalf("AllowPush: %v", err)
	}

	// Refused: push to main, delete of session branch, tag push, ungranted sibling repo.
	for _, tc := range []struct {
		name string
		url  string
		body []byte
	}{
		{"main", "https://github.com/acme/app.git/git-receive-pack", makeReceivePackBody([]string{shaA + " " + shaB + " refs/heads/main\n"}, []byte("PACK"))},
		{"delete_session", "https://github.com/acme/app.git/git-receive-pack", makeReceivePackBody([]string{shaA + " " + zero + " " + refPrefix + "fix\n"}, []byte("PACK"))},
		{"tag", "https://github.com/acme/app.git/git-receive-pack", makeReceivePackBody([]string{zero + " " + shaA + " refs/tags/v1.0.0\n"}, []byte("PACK"))},
		{"other_repo", "https://github.com/acme/other.git/git-receive-pack", sessionPushBody},
		{"malformed_pkt", "https://github.com/acme/app.git/git-receive-pack", []byte("0000")},
	} {
		code, respBody := postPush(tc.url, tc.body, false)
		if code != http.StatusForbidden {
			t.Fatalf("push %s = %d %q, want 403", tc.name, code, respBody)
		}
	}
	if h.upstreamHits.Load() != 0 {
		t.Fatalf("refused pushes reached upstream: hits=%d", h.upstreamHits.Load())
	}

	// 3. Allowed: session branch push on granted repo passes (plain and gzipped),
	//    even though body > 64-byte upload budget!
	if code, respBody := postPush("https://github.com/acme/app.git/git-receive-pack", sessionPushBody, false); code != http.StatusOK {
		t.Fatalf("granted session push = %d %q, want 200", code, respBody)
	}
	if code, respBody := postPush("https://github.com/acme/app.git/git-receive-pack", sessionPushBody, true); code != http.StatusOK {
		t.Fatalf("granted gzipped session push = %d %q, want 200", code, respBody)
	}
	if h.upstreamHits.Load() != 2 {
		t.Fatalf("upstreamHits = %d, want 2", h.upstreamHits.Load())
	}

	// 4. Revoke push grant live -> subsequent push refused again.
	if err := h.engine.DenyPush("github.com/acme/app"); err != nil {
		t.Fatalf("DenyPush: %v", err)
	}
	if code, _ := postPush("https://github.com/acme/app.git/git-receive-pack", sessionPushBody, false); code != http.StatusForbidden {
		t.Fatalf("push after DenyPush = %d, want 403", code)
	}
}

func TestServiceRulesRegistriesMintEndpointsAndScopedAllowLift(t *testing.T) {
	h := newInterceptHarness(t, Config{
		Session:   "devbox/reg",
		SessionID: "reg23456",
		Sandbox:   SandboxConfig{Preset: PresetBalanced},
	}, true)
	client := h.client(t, false)

	// Token-minting endpoints across registries are refused with service:mint.
	mintChecks := []struct {
		method string
		url    string
	}{
		{http.MethodPost, "https://registry.npmjs.org/-/npm/v1/tokens"},
		{http.MethodPut, "https://registry.npmjs.org/-/user/org.couchdb.user:alice"},
		{http.MethodPost, "https://pypi.org/_/oidc/mint-token"},
		{http.MethodPut, "https://crates.io/api/v1/me/tokens"},
		{http.MethodPost, "https://api.github.com/app/installations/1/access_tokens"},
	}
	for _, tc := range mintChecks {
		req, _ := http.NewRequest(tc.method, tc.url, strings.NewReader("{}"))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.url, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s = %d, want 403", tc.method, tc.url, resp.StatusCode)
		}
	}
	sawMintRule := false
	for _, ev := range h.events() {
		if ev.Rule == "service:mint" && ev.Decision == string(ActionDeny) {
			sawMintRule = true
			break
		}
	}
	if !sawMintRule {
		t.Fatalf("expected at least one service:mint audit event")
	}

	// goproxy write refused; npm scoped package (%2f) GET still works!
	reqGo, _ := http.NewRequest(http.MethodPost, "https://proxy.golang.org/example.com/@v/list", strings.NewReader("x"))
	respGo, err := client.Do(reqGo)
	if err != nil {
		t.Fatalf("goproxy POST: %v", err)
	}
	_ = respGo.Body.Close()
	if respGo.StatusCode != http.StatusForbidden {
		t.Fatalf("goproxy POST = %d, want 403", respGo.StatusCode)
	}

	respNPM, err := client.Get("https://registry.npmjs.org/@scope%2fpkg")
	if err != nil {
		t.Fatalf("npm scoped GET: %v", err)
	}
	_ = respNPM.Body.Close()
	if respNPM.StatusCode != http.StatusOK {
		t.Fatalf("npm scoped GET = %d, want 200", respNPM.StatusCode)
	}

	// Explicit scoped allow lifts a static service deny.
	if err := h.engine.Allow("POST api.github.com/user/repos"); err != nil {
		t.Fatalf("Allow scoped rule: %v", err)
	}
	reqRepo, _ := http.NewRequest(http.MethodPost, "https://api.github.com/user/repos", strings.NewReader(`{"name":"ok"}`))
	respRepo, err := client.Do(reqRepo)
	if err != nil {
		t.Fatalf("POST /user/repos after explicit allow: %v", err)
	}
	_ = respRepo.Body.Close()
	if respRepo.StatusCode != http.StatusOK {
		t.Fatalf("POST /user/repos after explicit allow = %d, want 200", respRepo.StatusCode)
	}
}

func TestPushGrantUnderLockedPresetAndNonPresetForge(t *testing.T) {
	const sessID = "lck23456"
	refPrefix := "refs/heads/" + brand.Name + "/" + sessID + "/"
	zero := strings.Repeat("0", 40)
	shaA := strings.Repeat("a", 40)

	// 1. Static network.push under PresetLocked opens DNS, CONNECT:443
	//    (ModeIntercept), and strictly Git smart-HTTP push endpoints for the
	//    granted repo — without opening port 80 or unrelated paths/repos.
	lockedEng, err := NewEngine(Config{
		Session:   "devbox/locked",
		SessionID: sessID,
		Sandbox:   SandboxConfig{Preset: PresetLocked},
		Network:   NetworkConfig{Push: []string{"github.com/acme/app"}},
	})
	if err != nil {
		t.Fatalf("NewEngine locked: %v", err)
	}
	if d := lockedEng.DecideDNS("github.com"); d.Action != ActionAllow || d.Rule != "push:github.com/acme/app" {
		t.Fatalf("locked DecideDNS(github.com) = %+v, want allow push:github.com/acme/app", d)
	}
	if d := lockedEng.Decide(Request{Host: "github.com", Port: 443}); d.Action != ActionAllow || d.Mode != ModeIntercept {
		t.Fatalf("locked Decide(github.com:443) = %+v, want allow intercept", d)
	}
	if d := lockedEng.Decide(Request{Host: "github.com", Port: 80}); d.Action != ActionDeny {
		t.Fatalf("locked Decide(github.com:80) = %+v, want deny", d)
	}
	for _, allowed := range []Request{
		{Host: "github.com", Port: 443, Method: http.MethodGet, Path: "/acme/app.git/info/refs"},
		{Host: "github.com", Port: 443, Method: http.MethodGet, Path: "/acme/app/info/refs"},
		{Host: "github.com", Port: 443, Method: http.MethodPost, Path: "/acme/app.git/git-receive-pack"},
		{Host: "github.com", Port: 443, Method: http.MethodPost, Path: "/acme/app/git-receive-pack"},
	} {
		if d := lockedEng.DecideHTTP(allowed); d.Action != ActionAllow || d.Mode != ModeIntercept {
			t.Fatalf("locked DecideHTTP(%s %s) = %+v, want allow intercept", allowed.Method, allowed.Path, d)
		}
	}
	for _, denied := range []Request{
		{Host: "github.com", Port: 443, Method: http.MethodGet, Path: "/acme/other.git/info/refs"},
		{Host: "github.com", Port: 443, Method: http.MethodPost, Path: "/acme/other.git/git-receive-pack"},
		{Host: "github.com", Port: 443, Method: http.MethodGet, Path: "/acme/app"},
		{Host: "github.com", Port: 443, Method: http.MethodPost, Path: "/acme/app/issues"},
		{Host: "github.com", Port: 443, Method: http.MethodPost, Path: "/acme/app.git/git-upload-pack"},
		{Host: "github.com", Port: 443, Method: http.MethodPost, Path: "/acme/app.git/info/refs"},
		{Host: "github.com", Port: 80, Method: http.MethodGet, Path: "/acme/app.git/info/refs"},
	} {
		if d := lockedEng.DecideHTTP(denied); d.Action != ActionDeny {
			t.Fatalf("locked DecideHTTP(%s %s:%d) = %+v, want deny", denied.Method, denied.Path, denied.Port, d)
		}
	}

	// Locks and explicit denies still beat network.push.
	deniedEng, err := NewEngine(Config{
		Session:   "devbox/denied",
		SessionID: sessID,
		Sandbox:   SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Push: []string{"github.com/acme/app"},
			Deny: []string{"github.com"},
		},
	})
	if err != nil {
		t.Fatalf("NewEngine denied: %v", err)
	}
	if d := deniedEng.DecideDNS("github.com"); d.Action != ActionDeny {
		t.Fatalf("denied DecideDNS = %+v, want deny", d)
	}
	if d := deniedEng.Decide(Request{Host: "github.com", Port: 443}); d.Action != ActionDeny {
		t.Fatalf("denied Decide = %+v, want deny", d)
	}
	if d := deniedEng.DecideHTTP(Request{Host: "github.com", Port: 443, Method: http.MethodPost, Path: "/acme/app.git/git-receive-pack"}); d.Action != ActionDeny {
		t.Fatalf("denied DecideHTTP = %+v, want deny", d)
	}

	// 2. Live AllowPush for a non-preset custom forge host under PresetBalanced
	//    works end-to-end through DNS, CONNECT, /info/refs and git-receive-pack,
	//    while refusing unrelated paths on that custom forge host.
	h := newInterceptHarness(t, Config{
		Session:   "devbox/forge",
		SessionID: sessID,
		Sandbox:   SandboxConfig{Preset: PresetBalanced},
	}, true)
	if d := h.engine.DecideDNS("git.corp.example"); d.Action != ActionDeny {
		t.Fatalf("before AllowPush DecideDNS(git.corp.example) = %+v, want deny", d)
	}
	if err := h.engine.AllowPush("git.corp.example/team/app"); err != nil {
		t.Fatalf("AllowPush(git.corp.example/team/app): %v", err)
	}
	if d := h.engine.DecideDNS("git.corp.example"); d.Action != ActionAllow {
		t.Fatalf("after AllowPush DecideDNS(git.corp.example) = %+v, want allow", d)
	}
	if d := h.engine.Decide(Request{Host: "git.corp.example", Port: 443}); d.Action != ActionAllow || d.Mode != ModeIntercept {
		t.Fatalf("after AllowPush Decide(git.corp.example:443) = %+v, want allow intercept", d)
	}

	client := h.client(t, false)
	respRefs, err := client.Get("https://git.corp.example/team/app.git/info/refs?service=git-receive-pack")
	if err != nil {
		t.Fatalf("GET custom forge /info/refs: %v", err)
	}
	_ = respRefs.Body.Close()
	if respRefs.StatusCode != http.StatusOK {
		t.Fatalf("GET custom forge /info/refs = %d, want 200", respRefs.StatusCode)
	}

	pushBody := makeReceivePackBody([]string{
		zero + " " + shaA + " " + refPrefix + "fix\x00report-status\n",
	}, []byte("PACK"))
	reqPush, _ := http.NewRequest(http.MethodPost, "https://git.corp.example/team/app.git/git-receive-pack", bytes.NewReader(pushBody))
	respPush, err := client.Do(reqPush)
	if err != nil {
		t.Fatalf("POST custom forge git-receive-pack: %v", err)
	}
	_ = respPush.Body.Close()
	if respPush.StatusCode != http.StatusOK {
		t.Fatalf("POST custom forge git-receive-pack = %d, want 200", respPush.StatusCode)
	}

	hitsBefore := h.upstreamHits.Load()
	for _, rawURL := range []string{
		"https://git.corp.example/api/v4/projects",
		"https://git.corp.example/team/other.git/info/refs?service=git-receive-pack",
		"https://git.corp.example/team/app/issues",
	} {
		respDeny, err := client.Get(rawURL)
		if err != nil {
			t.Fatalf("GET %s: %v", rawURL, err)
		}
		_ = respDeny.Body.Close()
		if respDeny.StatusCode != http.StatusForbidden {
			t.Fatalf("GET %s = %d, want 403", rawURL, respDeny.StatusCode)
		}
	}
	if h.upstreamHits.Load() != hitsBefore {
		t.Fatalf("unrelated custom forge path reached upstream")
	}
}

func TestPushGrantFreshConnectionAfterExhaustedUploadBudget(t *testing.T) {
	const sessID = "bdg23456"
	refPrefix := "refs/heads/" + brand.Name + "/" + sessID + "/"
	zero := strings.Repeat("0", 40)
	shaA := strings.Repeat("a", 40)

	h := newInterceptHarness(t, Config{
		Session:   "devbox/budget-push",
		SessionID: sessID,
		Sandbox:   SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{
			Push:         []string{"github.com/acme/app"},
			UploadBudget: "1K",
		},
	}, true)

	// 1. Exhaust github.com's 1 KiB hourly upload budget with a non-push POST.
	c1 := h.client(t, false)
	reqExhaust, _ := http.NewRequest(http.MethodPost, "https://github.com/acme/app/upload", bytes.NewReader(bytes.Repeat([]byte("X"), 1500)))
	respExhaust, err := c1.Do(reqExhaust)
	if err != nil {
		t.Fatalf("non-push POST to exhaust budget: %v", err)
	}
	_ = respExhaust.Body.Close()
	if respExhaust.StatusCode != http.StatusForbidden {
		t.Fatalf("budget-exhausting POST status = %d, want 403", respExhaust.StatusCode)
	}
	if _, _, _, limited := h.egressSrv.UploadBudget.Remaining("github.com"); !limited {
		t.Fatalf("expected upload budget to be active")
	}
	if rem, _, _, _ := h.egressSrv.UploadBudget.Remaining("github.com"); rem != 0 {
		t.Fatalf("remaining upload budget = %d, want 0 (exhausted)", rem)
	}

	// 2. Over a FRESH proxy connection, another non-push upload is STILL refused
	//    with 403 upload_budget.
	c2 := h.client(t, false)
	reqBlocked, _ := http.NewRequest(http.MethodPost, "https://github.com/acme/app/upload", bytes.NewReader([]byte("tiny")))
	respBlocked, err := c2.Do(reqBlocked)
	if err != nil {
		t.Fatalf("fresh-connection non-push POST: %v", err)
	}
	blockedBody, _ := io.ReadAll(respBlocked.Body)
	_ = respBlocked.Body.Close()
	if respBlocked.StatusCode != http.StatusForbidden || !strings.Contains(string(blockedBody), "upload budget") {
		t.Fatalf("fresh-connection non-push POST = %d %q, want 403 upload budget", respBlocked.StatusCode, string(blockedBody))
	}

	// 3. Over a FRESH proxy connection, a granted session-branch git-receive-pack
	//    push STILL succeeds (200) even though github.com's upload budget is 0.
	c3 := h.client(t, false)
	pushBody := makeReceivePackBody([]string{
		zero + " " + shaA + " " + refPrefix + "fix\x00report-status\n",
	}, bytes.Repeat([]byte("P"), 2048))
	reqPush, _ := http.NewRequest(http.MethodPost, "https://github.com/acme/app.git/git-receive-pack", bytes.NewReader(pushBody))
	respPush, err := c3.Do(reqPush)
	if err != nil {
		t.Fatalf("fresh-connection granted push: %v", err)
	}
	pushRespBody, _ := io.ReadAll(respPush.Body)
	_ = respPush.Body.Close()
	if respPush.StatusCode != http.StatusOK {
		t.Fatalf("fresh-connection granted push = %d %q, want 200", respPush.StatusCode, string(pushRespBody))
	}

	// 4. Same guarantee over a fresh transparent TLS connection (HandleTransparent).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	clientConn, serverConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.egressSrv.HandleTransparent(ctx, serverConn, "github.com", 443)
	}()
	tClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialTLSContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				tc := tls.Client(clientConn, &tls.Config{
					MinVersion: tls.VersionTLS12,
					ServerName: "github.com",
					RootCAs:    h.egressSrv.CA.CertPool(),
					NextProtos: []string{"http/1.1"},
				})
				if err := tc.HandshakeContext(dctx); err != nil {
					_ = clientConn.Close()
					return nil, err
				}
				return tc, nil
			},
		},
	}
	reqTrans, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://github.com/acme/app.git/git-receive-pack", bytes.NewReader(pushBody))
	respTrans, err := tClient.Do(reqTrans)
	if err != nil {
		t.Fatalf("transparent granted push after exhausted budget: %v", err)
	}
	transBody, _ := io.ReadAll(respTrans.Body)
	_ = respTrans.Body.Close()
	tClient.CloseIdleConnections()
	_ = clientConn.Close()
	<-done
	if respTrans.StatusCode != http.StatusOK {
		t.Fatalf("transparent granted push = %d %q, want 200", respTrans.StatusCode, string(transBody))
	}
}

func TestAllowPushAndDenyPushCaseInsensitive(t *testing.T) {
	eng, err := NewEngine(Config{
		Session:   "devbox/push-case",
		SessionID: "cas23456",
		Sandbox:   SandboxConfig{Preset: PresetBalanced},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	if err := eng.AllowPush("github.com/Acme/App"); err != nil {
		t.Fatalf("AllowPush mixed case: %v", err)
	}
	// Re-adding with different case must deduplicate instead of adding a second grant.
	if err := eng.AllowPush("github.com/acme/app"); err != nil {
		t.Fatalf("AllowPush lower case: %v", err)
	}
	if got := len(eng.snap.Load().pushGrants); got != 1 {
		t.Fatalf("pushGrants count after case-variant AllowPush = %d, want 1", got)
	}
	if !eng.IsPushAllowed("github.com", "acme/app") {
		t.Fatalf("IsPushAllowed(acme/app) = false, want true")
	}

	// Revoking with a different case must remove the grant.
	if err := eng.DenyPush("github.com/ACME/APP"); err != nil {
		t.Fatalf("DenyPush upper case: %v", err)
	}
	if eng.IsPushAllowed("github.com", "Acme/App") || eng.IsPushAllowed("github.com", "acme/app") {
		t.Fatalf("push grant survived case-variant DenyPush")
	}
	if got := len(eng.snap.Load().pushGrants); got != 0 {
		t.Fatalf("pushGrants count after DenyPush = %d, want 0", got)
	}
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
