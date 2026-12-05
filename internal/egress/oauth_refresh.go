package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

type oauthRefreshPayload struct {
	ClientID      string `json:"client_id"`
	GrantType     string `json:"grant_type"`
	RefreshReason string `json:"refresh_reason,omitempty"`
	RefreshToken  string `json:"refresh_token"`
}

type oauthRefreshResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Error        any    `json:"error"`
}

func (g *Gateway) resolveCredential(ctx context.Context, route *gatewayRoute) (resolvedCred, bool, error) {
	rc, ok := g.secrets.lookupResolved(route.slug)
	if !ok {
		return resolvedCred{}, false, nil
	}
	if rc.hasRefresh && rc.expiresAt > 0 && time.Now().Add(oauthRefreshSkew).Unix() >= rc.expiresAt {
		refreshed, err := g.refreshOAuthRoute(ctx, route, rc.rawValue, "proactive_expiry")
		if err != nil {
			// If the current access token has not actually expired yet, let it try
			// upstream; if it is already expired, fail cleanly now.
			if time.Now().Unix() >= rc.expiresAt {
				return rc, true, err
			}
			return rc, true, nil
		}
		return refreshed, true, nil
	}
	return rc, true, nil
}

func (g *Gateway) refreshOAuthRoute(ctx context.Context, route *gatewayRoute, failedAccess, reason string) (resolvedCred, error) {
	refreshCtx, cancelRefresh := context.WithTimeout(ctx, oauthRefreshTimeout)
	defer cancelRefresh()

	release, armed, gerr := g.secrets.acquireRefreshGate(refreshCtx, route.slug)
	if !armed {
		return resolvedCred{}, errors.New("no OAuth credential armed for route")
	}
	if gerr != nil {
		return resolvedCred{}, fmt.Errorf("wait for OAuth refresh: %w", gerr)
	}
	defer release()

	// Single-flight check: another concurrent request may have refreshed already.
	if cur, ok := g.secrets.lookupResolved(route.slug); ok && cur.rawValue != "" && cur.rawValue != failedAccess {
		if reason == "unauthorized" || cur.expiresAt == 0 || time.Now().Add(oauthRefreshSkew).Unix() < cur.expiresAt {
			return cur, nil
		}
	}

	snap, ok := g.secrets.oauthSnapshot(route.slug)
	if !ok || len(snap.refreshToken) == 0 || snap.tokenURL == "" || snap.clientID == "" {
		return resolvedCred{}, errors.New("OAuth credential cannot be refreshed (missing refresh token or token endpoint)")
	}
	defer clear(snap.refreshToken)
	defer clear(snap.idToken)

	var updated resolvedCred
	err := withAuthFileLock(refreshCtx, snap.lockFile, func() error {
		if done, derr := g.tryAdoptHostAuthFile(route, &snap, failedAccess, reason, &updated); done {
			return derr
		}

		toks, tokenHost, tokenPort, rerr := g.callOAuthRefreshEndpoint(refreshCtx, snap, reason)
		if rerr != nil {
			g.emitAudit(AuditEvent{
				Kind: "net", Host: tokenHost, Port: tokenPort,
				Mode: string(ModeGateway), Method: http.MethodPost, Path: "/oauth/token",
				Status: http.StatusUnauthorized, Rule: "oauth_refresh", Secret: snap.name,
				Decision: string(ActionDeny), Why: rerr.Error(),
			})
			return rerr
		}
		defer toks.Clear()

		var applied bool
		updated, applied = g.secrets.applyRefreshedOAuth(route.slug, snap.gen, toks)
		if !applied {
			return g.handleStaleRefresh(route, snap.name, &updated)
		}
		g.redactor.Merge(g.secrets.RedactMap())
		g.persistAndAuditRefreshedOAuth(snap, toks, tokenHost, tokenPort)
		return nil
	})
	if err != nil {
		return resolvedCred{}, err
	}
	return updated, nil
}

// tryAdoptHostAuthFile re-checks the host's auth.json under flock in case
// another session on this host already rotated the single-use refresh token.
func (g *Gateway) tryAdoptHostAuthFile(
	route *gatewayRoute,
	snap *oauthRefreshSnap,
	failedAccess, reason string,
	updated *resolvedCred,
) (bool, error) {
	if snap.authFile == "" {
		return false, nil
	}
	fileToks, err := ReadCodexAuthFile(snap.authFile)
	if err != nil {
		return false, nil
	}
	defer fileToks.Clear()

	adopted := string(fileToks.AccessToken)
	notExpired := fileToks.ExpiresAt == 0 || time.Now().Add(oauthRefreshSkew).Unix() < fileToks.ExpiresAt
	if adopted != "" && adopted != failedAccess && (reason == "unauthorized" || notExpired) {
		var applied bool
		*updated, applied = g.secrets.applyRefreshedOAuth(route.slug, snap.gen, fileToks)
		if !applied {
			return true, g.handleStaleRefresh(route, snap.name, updated)
		}
		g.redactor.Merge(g.secrets.RedactMap())
		g.emitAudit(AuditEvent{
			Kind: "net", Host: route.upstreamHost, Port: route.upstreamPort,
			Mode: string(ModeGateway), Method: http.MethodPost, Path: "/oauth/token",
			Status: http.StatusOK, Rule: "oauth_refresh", Secret: snap.name,
			Decision: string(ActionAllow), Why: "adopted refreshed token from host auth file",
		})
		return true, nil
	}
	// Even if access_token still needs refresh, prefer the latest refresh_token
	// on disk in case it rotated earlier.
	if fileToks.RefreshToken != "" {
		clear(snap.refreshToken)
		snap.refreshToken = []byte(string(fileToks.RefreshToken))
	}
	if fileToks.IDToken != "" {
		clear(snap.idToken)
		snap.idToken = []byte(string(fileToks.IDToken))
	}
	return false, nil
}

func (g *Gateway) persistAndAuditRefreshedOAuth(snap oauthRefreshSnap, toks OAuthTokens, tokenHost string, tokenPort int) {
	var persistErr error
	if snap.authFile != "" {
		// Best-effort atomic update of the host's pre-existing auth.json under flock.
		// Preserve the intentional no-op when the user removed the file on logout.
		if werr := writeCodexAuthFileAtomic(snap.authFile, toks); werr != nil && !errors.Is(werr, os.ErrNotExist) {
			persistErr = werr
		}
	}
	if persistErr != nil {
		g.emitAudit(AuditEvent{
			Kind: "net", Host: tokenHost, Port: tokenPort,
			Mode: string(ModeGateway), Method: http.MethodPost, Path: "/oauth/token",
			Status: http.StatusOK, Rule: "oauth_refresh", Secret: snap.name,
			Decision: "error",
			Why:      fmt.Sprintf("refreshed OAuth token in memory, but failed to persist host auth file (%v). Try: check permissions and free space on the host auth directory or sign in again", persistErr),
		})
		return
	}
	g.emitAudit(AuditEvent{
		Kind: "net", Host: tokenHost, Port: tokenPort,
		Mode: string(ModeGateway), Method: http.MethodPost, Path: "/oauth/token",
		Status: http.StatusOK, Rule: "oauth_refresh", Secret: snap.name,
		Decision: string(ActionAllow), Why: "refreshed OAuth access token",
	})
}

func (g *Gateway) handleStaleRefresh(route *gatewayRoute, secretName string, out *resolvedCred) error {
	cur, ok := g.secrets.lookupResolved(route.slug)
	if !ok {
		return errors.New("OAuth credential was cleared during refresh")
	}
	*out = cur
	g.emitAudit(AuditEvent{
		Kind: "net", Host: route.upstreamHost, Port: route.upstreamPort,
		Mode: string(ModeGateway), Method: http.MethodPost, Path: "/oauth/token",
		Status: http.StatusOK, Rule: "oauth_refresh", Secret: secretName,
		Decision: string(ActionAllow), Why: "discarded stale OAuth refresh after credential re-arm",
	})
	return nil
}

func (g *Gateway) callOAuthRefreshEndpoint(ctx context.Context, snap oauthRefreshSnap, reason string) (OAuthTokens, string, int, error) {
	u, err := url.Parse(snap.tokenURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" {
		return OAuthTokens{}, "", 0, fmt.Errorf("invalid OAuth token URL %q", snap.tokenURL)
	}
	host, err := normalizeHost(u.Hostname())
	if err != nil {
		return OAuthTokens{}, u.Hostname(), 443, err
	}
	port := 443
	if p := u.Port(); p != "" {
		if n, perr := strconv.Atoi(p); perr == nil && n >= 1 && n <= 65535 {
			port = n
		}
	}
	tokenPath, perr := cleanUpstreamPath(u.Path, u.EscapedPath())
	if perr != nil {
		return OAuthTokens{}, host, port, fmt.Errorf("invalid OAuth token URL path %q: %w", u.Path, perr)
	}
	if dec := g.engine.DecideGateway(host, port, http.MethodPost, tokenPath); dec.Action != ActionAllow {
		return OAuthTokens{}, host, port, fmt.Errorf("OAuth refresh host %s denied by policy (%s)", host, dec.Rule)
	}
	addrs, err := g.dialer.ResolveAndCheck(ctx, host, port)
	if err != nil {
		return OAuthTokens{}, host, port, fmt.Errorf("resolve OAuth refresh host %s: %w", host, err)
	}

	body, err := json.Marshal(oauthRefreshPayload{
		ClientID:      snap.clientID,
		GrantType:     "refresh_token",
		RefreshReason: reason,
		RefreshToken:  string(snap.refreshToken),
	})
	if err != nil {
		return OAuthTokens{}, host, port, fmt.Errorf("encode refresh request: %w", err)
	}
	defer clear(body)

	rctx, cancel := context.WithTimeout(withCheckedAddrs(ctx, addrs), oauthRefreshTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, snap.tokenURL, bytes.NewReader(body))
	if err != nil {
		return OAuthTokens{}, host, port, fmt.Errorf("build refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := g.oauthClient.Do(req)
	if err != nil {
		return OAuthTokens{}, host, port, fmt.Errorf("OAuth token refresh failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxAuthFileBytes))
	if err != nil {
		return OAuthTokens{}, host, port, fmt.Errorf("read OAuth refresh response: %w", err)
	}
	defer clear(respBytes)

	if resp.StatusCode != http.StatusOK {
		return OAuthTokens{}, host, port, fmt.Errorf("OAuth token refresh returned HTTP %d", resp.StatusCode)
	}
	var parsed oauthRefreshResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return OAuthTokens{}, host, port, fmt.Errorf("decode OAuth refresh response: %w", err)
	}
	acc := strings.TrimSpace(parsed.AccessToken)
	if acc == "" {
		return OAuthTokens{}, host, port, errors.New("OAuth refresh response had no access_token")
	}
	ref := strings.TrimSpace(parsed.RefreshToken)
	if ref == "" {
		ref = string(snap.refreshToken)
	}
	idt := strings.TrimSpace(parsed.IDToken)
	if idt == "" {
		idt = string(snap.idToken)
	}
	acctID := ParseJWTAccountID(idt)
	if acctID == "" {
		acctID = ParseJWTAccountID(acc)
	}
	if acctID == "" {
		acctID = snap.accountID
	}
	exp := ParseJWTExpiry(acc)
	if exp == 0 && parsed.ExpiresIn > 0 {
		exp = time.Now().Add(time.Duration(parsed.ExpiresIn) * time.Second).Unix()
	}
	return OAuthTokens{
		AccessToken:  api.Secret(acc),
		RefreshToken: api.Secret(ref),
		IDToken:      api.Secret(idt),
		AccountID:    acctID,
		ExpiresAt:    exp,
	}, host, port, nil
}

// refreshRoundTripper wraps the gateway's upstream http.Transport to perform one
// transparent OAuth refresh-and-retry when a subscription route answers 401.
type refreshRoundTripper struct {
	base *http.Transport
	gw   *Gateway
}

func (rt *refreshRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := rt.base.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("gateway upstream round trip: %w", err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}
	state, ok := req.Context().Value(gatewayStateKey{}).(*gatewayReqState)
	if !ok || !state.hasOAuthRefresh {
		return resp, nil
	}

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAuthFileBytes))
	_ = resp.Body.Close()

	refreshed, rerr := rt.gw.refreshOAuthRoute(req.Context(), state.route, state.rawAccessToken, "unauthorized")
	if rerr != nil {
		return syntheticAuthExpiredResponse(req, state.route, state.credName, rerr), nil
	}

	retryReq := req.Clone(req.Context())
	retryReq.Body = io.NopCloser(bytes.NewReader(state.bodyBytes))
	retryReq.ContentLength = int64(len(state.bodyBytes))
	stripGuestCredentials(retryReq.Header, refreshed.header)
	retryReq.Header.Set(refreshed.header, refreshed.headerVal)
	for k, v := range refreshed.extraHeaders {
		retryReq.Header.Set(k, v)
	}
	state.rawAccessToken = refreshed.rawValue
	retryResp, retryErr := rt.base.RoundTrip(retryReq)
	if retryErr != nil {
		return nil, fmt.Errorf("gateway upstream retry after OAuth refresh: %w", retryErr)
	}
	return retryResp, nil
}

func oauthRecoveryHint(route *gatewayRoute, secretName string) string {
	agentKind := ""
	if route != nil {
		agentKind = strings.TrimSpace(route.agentKind)
		if secretName == "" {
			secretName = strings.TrimSpace(route.secretEnv)
		}
	}
	secretName = strings.TrimSpace(secretName)
	switch {
	case agentKind != "" && secretName != "":
		return fmt.Sprintf("Try: run %s agents login %s <host> or update %s in config.toml", brand.Name, agentKind, secretName)
	case agentKind != "":
		return fmt.Sprintf("Try: run %s agents login %s <host> or re-arm the session secret", brand.Name, agentKind)
	case secretName != "":
		return fmt.Sprintf("Try: refresh your login or update %s in config.toml", secretName)
	default:
		return "Try: sign in again and re-arm the session secret"
	}
}

func oauthExpiredMessage(route *gatewayRoute, secretName string, err error) string {
	host := ""
	if route != nil {
		host = route.upstreamHost
	}
	return fmt.Sprintf("%s: OAuth token for %s expired and refresh failed (%s). %s",
		brand.Name, host, err.Error(), oauthRecoveryHint(route, secretName))
}

type bufResponseWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufResponseWriter) Header() http.Header         { return b.header }
func (b *bufResponseWriter) WriteHeader(code int)        { b.status = code }
func (b *bufResponseWriter) Write(p []byte) (int, error) { _, _ = b.body.Write(p); return len(p), nil }

func syntheticAuthExpiredResponse(req *http.Request, route *gatewayRoute, secretName string, err error) *http.Response {
	wire := routeWire(route)
	msg := oauthExpiredMessage(route, secretName, err)
	bw := &bufResponseWriter{header: make(http.Header), status: http.StatusUnauthorized}
	writeProviderError(bw, wire, http.StatusUnauthorized, providerAuthErrorType(wire), msg)
	body := bw.body.Bytes()
	return &http.Response{
		StatusCode:    bw.status,
		Status:        fmt.Sprintf("%d %s", bw.status, http.StatusText(bw.status)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        bw.header,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}
