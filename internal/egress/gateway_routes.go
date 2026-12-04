package egress

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
)

type gatewayResponseCapKey struct{}

type gatewayResponseCap struct {
	maxBytes   int64
	onTooLarge func()
}

func withGatewayResponseCap(ctx context.Context, capSpec gatewayResponseCap) context.Context {
	return context.WithValue(ctx, gatewayResponseCapKey{}, capSpec)
}

func gatewayResponseCapFrom(ctx context.Context) (gatewayResponseCap, bool) {
	capSpec, ok := ctx.Value(gatewayResponseCapKey{}).(gatewayResponseCap)
	return capSpec, ok
}

// Close releases idle upstream HTTP connections owned by the gateway.
func (g *Gateway) Close() {
	if g == nil || g.tr == nil {
		return
	}
	g.tr.CloseIdleConnections()
}

func closeGatewayBodyBounded(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return
	}
	if err := r.Body.Close(); err != nil && w != nil {
		w.Header().Set("Connection", "close")
	}
}

func (g *Gateway) readGatewayRequestBody(w http.ResponseWriter, r *http.Request, route *gatewayRoute, redactedPath string) ([]byte, bool) {
	var (
		bodyBytes []byte
		err       error
	)
	withBodyReadDeadline(r, false, func() {
		bodyBytes, err = decodeBoundedHeaderBody(r.Body, r.Header, MaxDecodedBodyBytes)
		if err == nil && r.Body != nil {
			_ = r.Body.Close()
		}
	})
	if err != nil {
		closeGatewayBodyBounded(w, r)
		status := http.StatusBadRequest
		if isTimeoutErr(err) {
			status = http.StatusRequestTimeout
		} else if errors.Is(err, ErrBodyTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		msg := fmt.Sprintf("%s: cannot read model request body for %s: %s. Try: send a complete request body within the size and time limits", brand.Name, route.upstreamHost, err.Error())
		g.rejectRequest(w, r, route, redactedPath, status, "model_guard", err.Error(), "invalid_request_error", msg)
		return nil, false
	}
	return bodyBytes, true
}

func (g *Gateway) rejectRequest(w http.ResponseWriter, r *http.Request, route *gatewayRoute, redactedPath string, status int, rule, why, errType, msg string) {
	closeGatewayBodyBounded(w, r)
	g.emitAudit(AuditEvent{
		Kind: "net", Host: route.upstreamHost, Port: route.upstreamPort,
		Mode: string(ModeGateway), Method: r.Method, Path: redactedPath,
		Status: status, Rule: rule, Decision: string(ActionDeny), Why: why,
	})
	writeProviderError(w, routeWire(route), status, errType, msg)
}

// RouteForURL returns the gateway route slug whose complete upstream origin
// (scheme, normalised host, and effective port) matches u, choosing
// deterministically by sorted slug order if multiple routes match.
func (g *Gateway) RouteForURL(u *url.URL) (string, bool) {
	if g == nil || u == nil {
		return "", false
	}
	wantScheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	wantHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	wantPort, ok := effectiveURLPort(wantScheme, u.Port())
	if !ok || wantHost == "" {
		return "", false
	}
	slugs := make([]string, 0, len(g.routes))
	for slug, r := range g.routes {
		if r.upstream == nil {
			continue
		}
		if strings.EqualFold(r.upstream.Scheme, wantScheme) &&
			r.upstreamHost == wantHost &&
			r.upstreamPort == wantPort {
			slugs = append(slugs, slug)
		}
	}
	if len(slugs) == 0 {
		return "", false
	}
	slices.Sort(slugs)
	return slugs[0], true
}

func effectiveURLPort(scheme, rawPort string) (int, bool) {
	if rawPort != "" {
		p, err := strconv.Atoi(rawPort)
		if err != nil || p < 1 || p > 65535 {
			return 0, false
		}
		return p, true
	}
	switch scheme {
	case "http":
		return 80, true
	case "https":
		return 443, true
	default:
		return 0, false
	}
}

// GatewayRouteConfig describes one model gateway route served by the egress
// process (decision 0053, spec 7.2 and 7.3).
type GatewayRouteConfig struct {
	Route     string             `json:"route"`                // e.g. "anthropic", "openai"
	Upstream  string             `json:"upstream"`             // e.g. "https://api.anthropic.com"
	Guard     *agents.ModelGuard `json:"guard,omitempty"`      // nil disables model body/path guard for custom routes
	AgentKind string             `json:"agent_kind,omitempty"` // optional agent kind from the agent table (agents.All) for recovery hints
	SecretEnv string             `json:"secret_env,omitempty"` // optional default secret name from the agent table (agents.All) for recovery hints
}

type gatewayRoute struct {
	slug         string
	upstream     *url.URL
	upstreamHost string
	upstreamPort int
	guard        *agents.ModelGuard
	agentKind    string
	secretEnv    string
}

func compileGatewayRoute(rc GatewayRouteConfig) (*gatewayRoute, error) {
	slug := normalizeRouteSlug(rc.Route)
	if slug == "" {
		return nil, fmt.Errorf("egress gateway: invalid route slug %q. Try: use a single path segment such as anthropic or openai", rc.Route)
	}
	u, err := url.Parse(strings.TrimSpace(rc.Upstream))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("egress gateway: route %q upstream %q must be an https URL. Try: use an origin such as https://api.anthropic.com", slug, rc.Upstream)
	}
	host, err := normalizeHost(u.Hostname())
	if err != nil {
		return nil, fmt.Errorf("egress gateway: route %q host: %w", slug, err)
	}
	port := 443
	if p := u.Port(); p != "" {
		port, err = strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("egress gateway: route %q has invalid port %q. Try: use a port between 1 and 65535", slug, p)
		}
	}
	return &gatewayRoute{
		slug:         slug,
		upstream:     u,
		upstreamHost: host,
		upstreamPort: port,
		guard:        rc.Guard,
		agentKind:    strings.TrimSpace(rc.AgentKind),
		secretEnv:    strings.TrimSpace(rc.SecretEnv),
	}, nil
}

// DefaultGatewayRoutes returns the built-in model gateway routes derived from
// the agent table (no agent-name branching). If agentKind names an agent with
// a ModelGateway or SubscriptionGateway, its routes are included; otherwise all
// built-in agent routes are available so multi-agent sessions and shell checks
// work out of the box.
func DefaultGatewayRoutes(agentKind string) []GatewayRouteConfig {
	addAgent := func(out []GatewayRouteConfig, seen map[string]bool, a agents.Agent) []GatewayRouteConfig {
		if a.ModelGateway != nil && !seen[a.ModelGateway.Route] {
			seen[a.ModelGateway.Route] = true
			out = append(out, GatewayRouteConfig{
				Route:     a.ModelGateway.Route,
				Upstream:  a.ModelGateway.Upstream,
				Guard:     a.ModelGuard,
				AgentKind: a.Kind,
			})
		}
		if a.SubscriptionGateway != nil && !seen[a.SubscriptionGateway.Route] {
			seen[a.SubscriptionGateway.Route] = true
			out = append(out, GatewayRouteConfig{
				Route:     a.SubscriptionGateway.Route,
				Upstream:  a.SubscriptionGateway.Upstream,
				Guard:     a.SubscriptionGateway.Guard,
				AgentKind: a.Kind,
				SecretEnv: a.SubscriptionGateway.SecretEnv,
			})
		}
		return out
	}
	seen := map[string]bool{}
	var out []GatewayRouteConfig
	if agentKind != "" {
		if a, ok := agents.Find(agentKind); ok && (a.ModelGateway != nil || a.SubscriptionGateway != nil) {
			return addAgent(out, seen, a)
		}
	}
	for _, a := range agents.All() {
		out = addAgent(out, seen, a)
	}
	return out
}

func stripGuestCredentials(h http.Header, extraHeader string) {
	for _, k := range standardCredentialHeaderNames() {
		h.Del(k)
	}
	for _, k := range []string{"Proxy-Authorization", "Chatgpt-Account-Id"} {
		h.Del(k)
	}
	if extraHeader != "" {
		h.Del(extraHeader)
	}
}

func isWebSocketUpgrade(r *http.Request) bool {
	for _, v := range r.Header.Values("Upgrade") {
		if strings.EqualFold(strings.TrimSpace(v), "websocket") {
			return true
		}
	}
	return false
}

func shouldInspectBody(method, cleanPath string, guard *agents.ModelGuard) bool {
	if guard == nil {
		return false
	}
	if !strings.EqualFold(method, http.MethodPost) &&
		!strings.EqualFold(method, http.MethodPut) &&
		!strings.EqualFold(method, http.MethodPatch) {
		return false
	}
	// File upload endpoints carry multipart form data rather than JSON.
	for _, f := range guard.Files {
		if matchFileEndpoint(f, method, cleanPath) {
			return false
		}
	}
	return true
}

func routeWire(route *gatewayRoute) string {
	if route != nil && route.guard != nil && route.guard.Wire != "" {
		return route.guard.Wire
	}
	return WireOpenAIResponses
}

func (g *Gateway) splitRoute(r *http.Request) (route *gatewayRoute, rawRest, escapedRest string, ok bool) {
	trimmed := strings.TrimPrefix(r.URL.Path, GatewayPathPrefix)
	slug, rest, hasRest := strings.Cut(trimmed, "/")
	route = g.routes[normalizeRouteSlug(slug)]
	if route == nil {
		return nil, "", "", false
	}
	if !hasRest {
		rawRest = "/"
	} else {
		rawRest = "/" + rest
	}
	escTrimmed := strings.TrimPrefix(r.URL.EscapedPath(), GatewayPathPrefix)
	_, escRest, escHas := strings.Cut(escTrimmed, "/")
	if !escHas {
		escapedRest = "/"
	} else {
		escapedRest = "/" + escRest
	}
	return route, rawRest, escapedRest, true
}
