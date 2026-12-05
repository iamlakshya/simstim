package egress

import (
	"encoding/json"
	"fmt"
	"strings"
)

// NeedsServiceBody reports whether an HTTP request to (host, method, canonPath)
// requires reading and decoding the request body before deciding whether to
// forward it upstream (GitHub visibility/contents/refs/GraphQL and git-receive-pack).
func (e *Engine) NeedsServiceBody(rawHost, method, canonPath string) bool {
	host, err := normalizeHost(rawHost)
	if err != nil {
		return false
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "POST" {
		if _, isPush := ExtractGitReceivePackRepo(canonPath); isPush {
			return true
		}
	}
	if host == "api.github.com" {
		if m == "POST" && canonPath == "/graphql" {
			return true
		}
		if m == "PATCH" && matchPathPattern("/repos/*/*", canonPath) {
			return true
		}
		if (m == "PUT" || m == "DELETE") && matchPathPattern("/repos/*/*/contents/**", canonPath) {
			return true
		}
		if m == "POST" && (matchPathPattern("/repos/*/*/git/refs", canonPath) || matchPathPattern("/repos/*/*/git/refs/**", canonPath)) {
			return true
		}
	}
	return false
}

func (e *Engine) checkGitHubAPI(s *policySnapshot, svc compiledService, host string, port int, method, canonPath string, body []byte) ServiceDecision {
	branchPrefix := sessionBranchPrefixFor(s.sessionID)
	refPrefix := ""
	if branchPrefix != "" {
		refPrefix = "refs/heads/" + branchPrefix
	}

	// PATCH /repos/{owner}/{repo}: refuse visibility or default_branch edits.
	if method == "PATCH" && matchPathPattern("/repos/*/*", canonPath) {
		return e.checkGitHubRepoPatch(host, port, method, canonPath, body)
	}

	// PUT / DELETE /repos/{owner}/{repo}/contents/{path}: require session branch prefix.
	if (method == "PUT" || method == "DELETE") && matchPathPattern("/repos/*/*/contents/**", canonPath) {
		return e.checkGitHubContentsWrite(host, port, method, canonPath, body, branchPrefix)
	}

	// POST /repos/{owner}/{repo}/git/refs: JSON body "ref" must be under refs/heads/<brand>/<id>/.
	if method == "POST" && (matchPathPattern("/repos/*/*/git/refs", canonPath) || matchPathPattern("/repos/*/*/git/refs/**", canonPath)) {
		return e.checkGitHubCreateRef(host, port, method, canonPath, body, refPrefix)
	}

	// PATCH / DELETE /repos/{owner}/{repo}/git/refs/{ref}: URL ref must be under heads/<brand>/<id>/.
	if (method == "PATCH" || method == "DELETE") && (matchPathPattern("/repos/*/*/git/refs/**", canonPath) || matchPathPattern("/repos/*/*/git/ref/**", canonPath)) {
		refSuffix := extractGitHubRefSuffix(canonPath)
		fullRef := "refs/" + strings.TrimPrefix(refSuffix, "refs/")
		if !IsAllowedSessionRef(fullRef, refPrefix) {
			reason := fmt.Sprintf("modifying ref %q outside %s is not allowed", fullRef, refPrefix)
			return ServiceDecision{
				Allowed: false,
				Rule:    "service:github",
				Why:     e.denyMethodHint(host, port, method, canonPath, reason),
			}
		}
		return ServiceDecision{Allowed: true}
	}

	// POST /graphql: parse document and enforce mutation restrictions.
	if method == "POST" && canonPath == "/graphql" {
		if err := checkGitHubGraphQL(body, svc.graphqlDenies, branchPrefix, refPrefix); err != nil {
			return ServiceDecision{
				Allowed: false,
				Rule:    "service:github_graphql",
				Why:     e.denyMethodHint(host, port, method, canonPath, err.Error()),
			}
		}
		return ServiceDecision{Allowed: true}
	}

	return ServiceDecision{Allowed: true}
}

func (e *Engine) checkGitHubRepoPatch(host string, port int, method, canonPath string, body []byte) ServiceDecision {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return ServiceDecision{
			Allowed: false,
			Rule:    "service:github",
			Why:     e.denyMethodHint(host, port, method, canonPath, "cannot inspect repository PATCH JSON body"),
		}
	}
	for _, k := range []string{"private", "visibility", "default_branch"} {
		if _, has := obj[k]; has {
			return ServiceDecision{
				Allowed: false,
				Rule:    "service:github",
				Why:     e.denyMethodHint(host, port, method, canonPath, "changing repository "+k+" is not allowed"),
			}
		}
	}
	return ServiceDecision{Allowed: true}
}

func (e *Engine) checkGitHubContentsWrite(host string, port int, method, canonPath string, body []byte, branchPrefix string) ServiceDecision {
	if filePath, ok := extractGitHubRepoSubpath(canonPath, "contents"); ok && touchesGitHubWorkflowPath(filePath) {
		return ServiceDecision{
			Allowed: false,
			Rule:    "service:github",
			Why:     e.denyMethodHint(host, port, method, canonPath, "changing .github files or workflows is not allowed"),
		}
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return ServiceDecision{
			Allowed: false,
			Rule:    "service:github",
			Why:     e.denyMethodHint(host, port, method, canonPath, "contents write requires a JSON body naming a branch under "+branchPrefix),
		}
	}
	branch, _ := obj["branch"].(string)
	if !IsAllowedSessionBranch(branch, branchPrefix) {
		reason := fmt.Sprintf("contents write to branch %q is outside %s (default branch writes are refused)", branch, branchPrefix)
		return ServiceDecision{
			Allowed: false,
			Rule:    "service:github",
			Why:     e.denyMethodHint(host, port, method, canonPath, reason),
		}
	}
	return ServiceDecision{Allowed: true}
}

func (e *Engine) checkGitHubCreateRef(host string, port int, method, canonPath string, body []byte, refPrefix string) ServiceDecision {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return ServiceDecision{
			Allowed: false,
			Rule:    "service:github",
			Why:     e.denyMethodHint(host, port, method, canonPath, "creating a git ref requires a JSON body naming a ref under "+refPrefix),
		}
	}
	ref, _ := obj["ref"].(string)
	if !IsAllowedSessionRef(ref, refPrefix) {
		reason := fmt.Sprintf("creating ref %q outside %s is not allowed", ref, refPrefix)
		return ServiceDecision{
			Allowed: false,
			Rule:    "service:github",
			Why:     e.denyMethodHint(host, port, method, canonPath, reason),
		}
	}
	return ServiceDecision{Allowed: true}
}

// extractGitHubRepoSubpath returns the path remainder after
// "/repos/<owner>/<repo>/<subprefix...>/" without matching inside owner/repo names.
func extractGitHubRepoSubpath(canonPath string, subprefix ...string) (string, bool) {
	segs := strings.Split(strings.TrimPrefix(canonPath, "/"), "/")
	if len(segs) < 3+len(subprefix)+1 || segs[0] != "repos" || segs[1] == "" || segs[2] == "" {
		return "", false
	}
	for i, want := range subprefix {
		if segs[3+i] != want {
			return "", false
		}
	}
	return strings.Join(segs[3+len(subprefix):], "/"), true
}

func extractGitHubRefSuffix(canonPath string) string {
	if suffix, ok := extractGitHubRepoSubpath(canonPath, "git", "refs"); ok {
		return suffix
	}
	if suffix, ok := extractGitHubRepoSubpath(canonPath, "git", "ref"); ok {
		return suffix
	}
	return ""
}
