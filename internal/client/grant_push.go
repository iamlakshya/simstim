package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

const maxForgeResponseBytes = 1 << 20 // 1 MiB

// PushTarget is one canonicalised git repository target for the push door.
type PushTarget struct {
	Host      string
	Path      string // "<owner>/<repo>" (or "<group>/<sub...>/<repo>" on GitLab)
	Canonical string // "<host>/<path>"
}

// PushCheckOptions configures CheckPushGrant on the laptop (spec 5.5, 8.1, 9.3).
type PushCheckOptions struct {
	Public     bool              // user explicitly passed --public
	ScopeHint  string            // layer flag for Try: hint, e.g. "--in devbox/auth-fix"
	Token      string            // optional forge token resolved on the laptop
	HTTPClient *http.Client      // optional HTTP client; defaults to 15s timeout client
	APIBase    map[string]string // optional host -> API base URL override for tests
}

// PushCheckResult reports the verified target and visibility of a push grant.
type PushCheckResult struct {
	Target   PushTarget
	Public   bool
	Verified bool
}

// ParsePushTarget parses and canonicalises raw into a PushTarget.
func ParsePushTarget(raw string) (PushTarget, error) {
	host, repoPath, canon, err := api.NormalizePushRepo(raw)
	if err != nil {
		msg, hint := err.Error(), "Pass a repository such as github.com/owner/repo."
		if before, after, ok := strings.Cut(msg, ". Try: "); ok {
			msg, hint = before, after
		}
		return PushTarget{}, &UserError{
			Msg:  msg,
			Hint: hint,
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	return PushTarget{Host: host, Path: repoPath, Canonical: canon}, nil
}

// CheckPushGrant verifies a push door target on the laptop before adding a
// push grant (isolation spec 5.5, 8.1, 9.3, question 17).
//
// When opts.Public is false, it queries the forge API from the laptop (using
// opts.Token when supplied) to confirm whether the repository is private. A
// public repository is refused with code "grant_public" (KindRefused) unless
// opts.Public is true. If the forge cannot confirm the repository is private,
// it fails closed with a Try: hint.
func CheckPushGrant(ctx context.Context, rawTarget string, opts PushCheckOptions) (PushCheckResult, error) {
	target, err := ParsePushTarget(rawTarget)
	if err != nil {
		return PushCheckResult{}, err
	}
	scopeHint := strings.TrimSpace(opts.ScopeHint)
	if scopeHint == "" {
		scopeHint = "--in <session>"
	}
	if opts.Public {
		return PushCheckResult{Target: target, Public: true, Verified: false}, nil
	}

	isPublic, verified, checkErr := queryForgePublic(ctx, target, opts)
	if checkErr != nil {
		return PushCheckResult{}, checkErr
	}
	if isPublic {
		return PushCheckResult{}, &UserError{
			Msg:  target.Path + " is a public repository, so each push publishes",
			Hint: fmt.Sprintf("%s policy allow push %s %s --public", brand.Name, target.Canonical, scopeHint),
			Code: "grant_public",
			Kind: KindRefused,
		}
	}
	if !verified {
		return PushCheckResult{}, &UserError{
			Msg:  fmt.Sprintf("cannot verify whether %s is a private repository", target.Canonical),
			Hint: fmt.Sprintf("Configure a forge token in [secrets] or pass %s policy allow push %s %s --public if you intend to push publicly.", brand.Name, target.Canonical, scopeHint),
			Code: "grant_public",
			Kind: KindRefused,
		}
	}
	return PushCheckResult{Target: target, Public: false, Verified: true}, nil
}

func forgeCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	if len(via) > 0 {
		orig := via[0].URL
		if strings.EqualFold(orig.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
			return fmt.Errorf("refusing non-HTTPS redirect to %s", req.URL.Host)
		}
		if !strings.EqualFold(req.URL.Host, orig.Host) {
			return fmt.Errorf("refusing cross-host redirect from %s to %s", orig.Host, req.URL.Host)
		}
	}
	return nil
}

func queryForgePublic(ctx context.Context, target PushTarget, opts PushCheckOptions) (isPublic, verified bool, err error) {
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout:       15 * time.Second,
			CheckRedirect: forgeCheckRedirect,
		}
	} else if hc.CheckRedirect == nil {
		clone := *hc
		clone.CheckRedirect = forgeCheckRedirect
		hc = &clone
	}
	scopeHint := strings.TrimSpace(opts.ScopeHint)
	if scopeHint == "" {
		scopeHint = "--in <session>"
	}

	switch target.Host {
	case "github.com":
		return queryGitHubPublic(ctx, hc, target, opts.Token, opts.APIBase["github.com"], scopeHint)
	case "gitlab.com":
		return queryGitLabPublic(ctx, hc, target, opts.Token, opts.APIBase["gitlab.com"], scopeHint)
	default:
		if custom := opts.APIBase[target.Host]; custom != "" {
			return queryGitHubPublic(ctx, hc, target, opts.Token, custom, scopeHint)
		}
		return false, false, &UserError{
			Msg:  fmt.Sprintf("cannot verify repository visibility on %s automatically", target.Host),
			Hint: fmt.Sprintf("Pass --public if you intend to allow pushes to %s: %s policy allow push %s %s --public.", target.Canonical, brand.Name, target.Canonical, scopeHint),
			Code: "grant_public",
			Kind: KindRefused,
		}
	}
}

func fetchForgeJSON(ctx context.Context, hc *http.Client, endpoint string, headers map[string]string, target PushTarget, forgeName, tokenVar, scopeHint string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return &UserError{
			Msg:  fmt.Sprintf("build %s visibility request: %v", forgeName, err),
			Hint: "Check the repository name.",
			Code: "bad_value",
			Kind: KindUsage,
		}
	}
	req.Header.Set("User-Agent", brand.Name)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return context.Canceled
		}
		return &UserError{
			Msg:  fmt.Sprintf("could not check whether %s is public: %v", target.Canonical, err),
			Hint: fmt.Sprintf("Check network access to %s, or pass --public if you intend to push publicly (%s policy allow push %s %s --public).", target.Host, brand.Name, target.Canonical, scopeHint),
			Code: "grant_public",
			Kind: KindRefused,
		}
	}
	defer func() { _ = resp.Body.Close() }()
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxForgeResponseBytes+1))
	if rerr != nil {
		if errors.Is(rerr, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return context.Canceled
		}
		return &UserError{
			Msg:  fmt.Sprintf("could not read %s response while checking %s: %v", forgeName, target.Canonical, rerr),
			Hint: fmt.Sprintf("Try again or pass --public (%s policy allow push %s %s --public).", brand.Name, target.Canonical, scopeHint),
			Code: "grant_public",
			Kind: KindRefused,
		}
	}
	if len(raw) > maxForgeResponseBytes {
		return &UserError{
			Msg:  fmt.Sprintf("%s response while checking %s exceeded %d bytes", forgeName, target.Canonical, maxForgeResponseBytes),
			Hint: fmt.Sprintf("Try again or pass --public (%s policy allow push %s %s --public).", brand.Name, target.Canonical, scopeHint),
			Code: "grant_public",
			Kind: KindRefused,
		}
	}
	if resp.StatusCode != http.StatusOK {
		hint := fmt.Sprintf("Configure %s in [secrets] so %s can confirm %s is private, or pass --public if it is public (%s policy allow push %s %s --public).", tokenVar, brand.Name, target.Canonical, brand.Name, target.Canonical, scopeHint)
		return &UserError{
			Msg:  fmt.Sprintf("%s returned HTTP %d while checking visibility of %s", forgeName, resp.StatusCode, target.Canonical),
			Hint: hint,
			Code: "grant_public",
			Kind: KindRefused,
		}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return &UserError{
			Msg:  fmt.Sprintf("unexpected %s response while checking %s", forgeName, target.Canonical),
			Hint: fmt.Sprintf("Try again or pass --public (%s policy allow push %s %s --public).", brand.Name, target.Canonical, scopeHint),
			Code: "grant_public",
			Kind: KindRefused,
		}
	}
	return nil
}

func queryGitHubPublic(ctx context.Context, hc *http.Client, target PushTarget, token, baseURL, scopeHint string) (isPublic, verified bool, err error) {
	if baseURL == "" {
		baseURL = "https://api.github.com"
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/repos/" + target.Path
	headers := map[string]string{"Accept": "application/vnd.github+json"}
	if tok := strings.TrimSpace(token); tok != "" {
		headers["Authorization"] = "Bearer " + tok
	}
	var doc struct {
		Private    *bool  `json:"private"`
		Visibility string `json:"visibility"`
	}
	if err := fetchForgeJSON(ctx, hc, endpoint, headers, target, "GitHub", "GITHUB_TOKEN", scopeHint, &doc); err != nil {
		return false, false, err
	}
	if strings.EqualFold(doc.Visibility, "public") || (doc.Private != nil && !*doc.Private) {
		return true, true, nil
	}
	if (doc.Private != nil && *doc.Private) || strings.EqualFold(doc.Visibility, "private") || strings.EqualFold(doc.Visibility, "internal") {
		return false, true, nil
	}
	return false, false, nil
}

func queryGitLabPublic(ctx context.Context, hc *http.Client, target PushTarget, token, baseURL, scopeHint string) (isPublic, verified bool, err error) {
	if baseURL == "" {
		baseURL = "https://gitlab.com"
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/api/v4/projects/" + url.PathEscape(target.Path)
	headers := map[string]string{}
	if tok := strings.TrimSpace(token); tok != "" {
		headers["PRIVATE-TOKEN"] = tok
	}
	var doc struct {
		Visibility string `json:"visibility"`
	}
	if err := fetchForgeJSON(ctx, hc, endpoint, headers, target, "GitLab", "GITLAB_TOKEN", scopeHint, &doc); err != nil {
		return false, false, err
	}
	if strings.EqualFold(doc.Visibility, "public") {
		return true, true, nil
	}
	if strings.EqualFold(doc.Visibility, "private") || strings.EqualFold(doc.Visibility, "internal") {
		return false, true, nil
	}
	return false, false, nil
}

// ResolveForgeToken fetches the laptop's configured forge token from [secrets]
// for host (GITHUB_TOKEN for github.com, GITLAB_TOKEN for gitlab.com) without
// failing when no token is configured.
func ResolveForgeToken(ctx context.Context, s Settings, host string, terminal bool) string {
	var candidates []string
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "github.com":
		candidates = []string{"GITHUB_TOKEN", "GH_TOKEN"}
	case "gitlab.com":
		candidates = []string{"GITLAB_TOKEN"}
	default:
		return ""
	}
	for _, name := range candidates {
		if _, ok := s.Secrets[name]; !ok {
			continue
		}
		vals, err := FetchSecrets(ctx, s, []string{name}, terminal)
		if err == nil {
			if tok := strings.TrimSpace(string(vals[name])); tok != "" {
				return tok
			}
		}
	}
	return ""
}
