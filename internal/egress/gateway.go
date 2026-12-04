package egress

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// GatewayPathPrefix is the URL prefix served by the egress model gateway on
// the sandbox's plain-HTTP proxy endpoint (e.g. http://127.0.0.1:3128/gw/anthropic).
const GatewayPathPrefix = api.GatewayPathPrefix

// GatewayOptions configures a model Gateway backed by httputil.ReverseProxy.
type GatewayOptions struct {
	Engine    *Engine
	Dialer    *SafeDialer
	Secrets   *SecretStore
	Mint      *MintRegistry
	Decoys    *DecoyRegistry
	Usage     *UsageTracker
	Redactor  *Redactor
	Audit     AuditSink
	Routes    []GatewayRouteConfig
	TLSConfig *tls.Config // optional test override; production uses verified system roots
}

// Gateway terminates plain-HTTP model API calls from inside the sandbox, strips
// every guest credential header, enforces ModelGuard, injects the real key from
// SecretStore, forwards over verified upstream TLS via httputil.ReverseProxy
// without TLS interception, and counts token usage.
type Gateway struct {
	engine           *Engine
	dialer           *SafeDialer
	secrets          *SecretStore
	mint             *MintRegistry
	decoys           *DecoyRegistry
	usage            *UsageTracker
	redactor         *Redactor
	audit            AuditSink
	routes           map[string]*gatewayRoute
	tr               *http.Transport
	oauthClient      *http.Client
	proxy            *httputil.ReverseProxy
	flows            *flowTracker
	bodyReadTimeout  time.Duration
	drainBodyTimeout time.Duration
}

type gatewayStateKey struct{}

type gatewayReqState struct {
	route           *gatewayRoute
	upstreamPath    string
	redactedPath    string
	credName        string
	credHeader      string
	credValue       string
	credExtra       map[string]string
	rawAccessToken  string
	hasOAuthRefresh bool
	bodyBytes       []byte
	decRule         string
	reqBytes        int64
	method          string
	gwGrants        []string
	gwSearch        bool
	audited         atomic.Bool
}

// NewGateway constructs a Gateway from opts and registers every route's
// upstream host on opts.Engine so direct CONNECT to model hosts is refused.
func NewGateway(opts GatewayOptions) (*Gateway, error) {
	if opts.Engine == nil {
		return nil, errors.New("egress gateway: Engine is required. Try: construct an Engine with NewEngine")
	}
	if opts.Dialer == nil {
		return nil, errors.New("egress gateway: Dialer is required. Try: construct a SafeDialer")
	}
	secrets := opts.Secrets
	if secrets == nil {
		secrets = NewSecretStore()
	}
	usage := opts.Usage
	if usage == nil {
		usage = NewUsageTracker()
	}
	redactor := opts.Redactor
	if redactor == nil {
		redactor = NewRedactor(nil)
	}

	routes := make(map[string]*gatewayRoute, len(opts.Routes))
	hosts := make([]string, 0, len(opts.Routes))
	for _, rc := range opts.Routes {
		r, err := compileGatewayRoute(rc)
		if err != nil {
			return nil, err
		}
		routes[r.slug] = r
		hosts = append(hosts, r.upstreamHost)
		if r.guard != nil {
			hosts = append(hosts, r.guard.Hosts...)
		}
	}
	if err := opts.Engine.RegisterGatewayHosts(hosts); err != nil {
		return nil, err
	}
	if opts.Mint != nil {
		for _, h := range hosts {
			opts.Mint.MarkBoundHost(h)
		}
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.TLSConfig != nil {
		tlsCfg = opts.TLSConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		tlsCfg.InsecureSkipVerify = false
	}

	tr := &http.Transport{
		DialContext:           opts.Dialer.DialContext,
		Proxy:                 nil,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	g := &Gateway{
		engine:   opts.Engine,
		dialer:   opts.Dialer,
		secrets:  secrets,
		mint:     opts.Mint,
		decoys:   opts.Decoys,
		usage:    usage,
		redactor: redactor,
		audit:    opts.Audit,
		routes:   routes,
		tr:       tr,
		oauthClient: &http.Client{
			Transport: tr,
			Timeout:   oauthRefreshTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("egress oauth: refusing redirect on OAuth token refresh")
			},
		},
	}
	g.proxy = &httputil.ReverseProxy{
		Transport:      &refreshRoundTripper{base: tr, gw: g},
		FlushInterval:  -1, // flush SSE chunks immediately
		Rewrite:        g.rewriteRequest,
		ModifyResponse: g.modifyResponse,
		ErrorHandler:   g.handleProxyError,
	}
	return g, nil
}

// ServeHTTP handles relative-path requests sent to the egress proxy. Requests
// under /gw/<route>/... are checked, armed with the host's real secret and
// proxied over verified TLS; any other relative request is refused.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Context().Value(interceptBodyControlKey{}) == nil {
		var finishBody func()
		r, finishBody = attachBodyControl(w, r, g.bodyReadTimeout, g.drainBodyTimeout, nil)
		defer finishBody()
	}
	if !strings.HasPrefix(r.URL.Path, GatewayPathPrefix) {
		http.Error(w, "egress proxy: direct non-proxy requests are not allowed. Try: send requests through the HTTP proxy or under "+GatewayPathPrefix+"<route>/", http.StatusForbidden)
		return
	}
	route, rawRest, escapedRest, ok := g.splitRoute(r)
	if !ok {
		http.Error(w, "egress gateway: unknown model gateway route. Try: check the agent's gateway base URL", http.StatusNotFound)
		return
	}
	state, bodyBytes, ok := g.prepareRequest(w, r, route, rawRest, escapedRest)
	if !ok {
		return
	}
	addrs, err := g.dialer.ResolveAndCheck(r.Context(), route.upstreamHost, route.upstreamPort)
	if err != nil {
		status, decision := errHTTPStatus(err)
		g.emitAudit(AuditEvent{
			Kind: "net", Host: route.upstreamHost, Port: route.upstreamPort,
			Mode: string(ModeGateway), Method: r.Method, Path: state.redactedPath,
			Status: status, Rule: "range", Secret: state.credName, Decision: decision, Why: err.Error(),
		})
		writeProviderError(w, routeWire(route), status, providerForbiddenType(routeWire(route)), err.Error())
		return
	}

	flowCtx, flowCancel := context.WithCancel(r.Context())
	defer flowCancel()
	unregister, allowed := g.flows.registerIfAllowed(&activeFlow{
		kind:     flowGateway,
		host:     route.upstreamHost,
		port:     route.upstreamPort,
		addrs:    addrs,
		method:   state.method,
		path:     state.upstreamPath,
		gwGrants: state.gwGrants,
		gwSearch: state.gwSearch,
		cancel:   flowCancel,
	}, g.engine, g.dialer.Addrs, nil)
	if !allowed {
		msg := fmt.Sprintf("%s: %s was denied by a policy update. Try: check the session policy and remove any deny rule for %s", brand.Name, route.upstreamHost, route.upstreamHost)
		g.rejectRequest(w, r, route, state.redactedPath, http.StatusForbidden, "policy_update", "denied by policy update", providerForbiddenType(routeWire(route)), msg)
		return
	}
	defer unregister()
	reqCtx := withCheckedAddrs(flowCtx, addrs)
	reqCtx = context.WithValue(reqCtx, gatewayStateKey{}, state)
	reqCopy := r.Clone(reqCtx)
	reqCopy.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	reqCopy.ContentLength = int64(len(bodyBytes))
	reqCopy.TransferEncoding = nil
	reqCopy.Header.Del("Content-Encoding")
	if len(bodyBytes) > 0 {
		reqCopy.Header.Set("Content-Length", strconv.Itoa(len(bodyBytes)))
	} else {
		reqCopy.Header.Del("Content-Length")
	}
	g.proxy.ServeHTTP(w, reqCopy)
}

func (g *Gateway) prepareRequest(
	w http.ResponseWriter,
	r *http.Request,
	route *gatewayRoute,
	rawRest, escapedRest string,
) (*gatewayReqState, []byte, bool) {
	wire := routeWire(route)
	if isWebSocketUpgrade(r) {
		msg := fmt.Sprintf("%s: WebSocket upgrades are not allowed on the model gateway for %s. Try: set supports_websockets = false in the provider config", brand.Name, route.upstreamHost)
		g.rejectRequest(w, r, route, g.redactor.Path(rawRest), http.StatusForbidden, "model_guard", "websocket upgrade refused on gateway", providerForbiddenType(wire), msg)
		return nil, nil, false
	}
	upstreamPath, err := cleanUpstreamPath(rawRest, escapedRest)
	if err != nil {
		msg := fmt.Sprintf("%s: invalid model API path at %s: %s. Try: send a canonical path", brand.Name, route.upstreamHost, err.Error())
		g.rejectRequest(w, r, route, g.redactor.Path(rawRest), http.StatusForbidden, "model_guard", err.Error(), providerForbiddenType(wire), msg)
		return nil, nil, false
	}
	redactedPath := g.redactor.Path(upstreamPath)
	if g.checkGatewayDecoy(w, r, route, redactedPath, nil) {
		return nil, nil, false
	}
	dec := g.engine.DecideGateway(route.upstreamHost, route.upstreamPort, r.Method, upstreamPath)
	if dec.Action != ActionAllow {
		msg := fmt.Sprintf("%s: %s is denied by policy (%s). Try: remove the deny rule before calling the model API", brand.Name, route.upstreamHost, dec.Rule)
		g.rejectRequest(w, r, route, redactedPath, http.StatusForbidden, dec.Rule, dec.Why, providerForbiddenType(wire), msg)
		return nil, nil, false
	}
	var usedGrants []string
	seenGrants := map[string]bool{}
	toolAllowed := func(grant string) bool {
		if !g.engine.ToolAllowed(route.upstreamHost, grant) {
			return false
		}
		if !seenGrants[grant] {
			seenGrants[grant] = true
			usedGrants = append(usedGrants, grant)
		}
		return true
	}
	if ref := checkModelPath(route.guard, r.Method, upstreamPath, toolAllowed); ref != nil {
		g.rejectRequest(w, r, route, redactedPath, http.StatusForbidden, "model_guard", ref.why, providerForbiddenType(wire), ref.message(g.engine.Session(), route.upstreamHost))
		return nil, nil, false
	}
	if shouldCountUsage(wire, r.Method, upstreamPath, http.StatusOK) {
		if budget := g.engine.ModelBudget(); budget > 0 {
			if used := g.usage.TotalTokens(); used >= budget {
				msg := modelBudgetMessage(g.engine.Session(), used, budget)
				g.emitAudit(AuditEvent{
					Kind: "net", Host: route.upstreamHost, Port: route.upstreamPort,
					Mode: string(ModeGateway), Method: r.Method, Path: redactedPath,
					Status: http.StatusTooManyRequests, Rule: "model_budget",
					Decision: string(ActionDeny), Why: fmt.Sprintf("model budget reached (%d/%d tokens)", used, budget),
					BudgetUsed: used, BudgetLimit: budget,
				})
				writeModelBudgetError(w, wire, msg)
				return nil, nil, false
			}
		}
	}
	var bodyBytes []byte
	withBodyReadDeadline(r, false, func() {
		bodyBytes, err = decodeBoundedHeaderBody(r.Body, r.Header, MaxDecodedBodyBytes)
	})
	if r.Body != nil {
		_ = r.Body.Close()
	}
	if err != nil {
		status := http.StatusBadRequest
		if isTimeoutErr(err) {
			status = http.StatusRequestTimeout
		} else if errors.Is(err, ErrBodyTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		msg := fmt.Sprintf("%s: cannot read model request body for %s: %s. Try: send a complete request body within the size and time limits", brand.Name, route.upstreamHost, err.Error())
		g.rejectRequest(w, r, route, redactedPath, status, "model_guard", err.Error(), "invalid_request_error", msg)
		return nil, nil, false
	}
	if g.checkGatewayDecoy(w, r, route, redactedPath, bodyBytes) {
		return nil, nil, false
	}
	var searchUsed bool
	if shouldInspectBody(r.Method, upstreamPath, route.guard) {
		var ref *guardRefusal
		ref, searchUsed = checkModelBodyWithReqs(route.guard, g.engine.Preset(), bodyBytes, toolAllowed)
		if ref != nil {
			g.rejectRequest(w, r, route, redactedPath, http.StatusForbidden, "model_guard", ref.why, providerForbiddenType(wire), ref.message(g.engine.Session(), route.upstreamHost))
			return nil, nil, false
		}
	}
	rc, armed, rerr := g.resolveCredential(r.Context(), route)
	if !armed {
		msg := fmt.Sprintf("%s: no bound credential is armed for model gateway route %q (%s). Try: arm the session secret from the laptop", brand.Name, route.slug, route.upstreamHost)
		g.rejectRequest(w, r, route, redactedPath, http.StatusUnauthorized, "secret_unarmed", "bound secret not armed", providerAuthErrorType(wire), msg)
		return nil, nil, false
	}
	if rerr != nil {
		msg := oauthExpiredMessage(route, rc.name, rerr)
		g.rejectRequest(w, r, route, redactedPath, http.StatusUnauthorized, "oauth_refresh", rerr.Error(), providerAuthErrorType(wire), msg)
		return nil, nil, false
	}
	return &gatewayReqState{
		route:           route,
		upstreamPath:    upstreamPath,
		redactedPath:    redactedPath,
		credName:        rc.name,
		credHeader:      rc.header,
		credValue:       rc.headerVal,
		credExtra:       rc.extraHeaders,
		rawAccessToken:  rc.rawValue,
		hasOAuthRefresh: rc.hasRefresh,
		bodyBytes:       bodyBytes,
		decRule:         dec.Rule,
		reqBytes:        int64(len(bodyBytes)),
		method:          r.Method,
		gwGrants:        usedGrants,
		gwSearch:        searchUsed,
	}, bodyBytes, true
}

func (g *Gateway) rewriteRequest(pr *httputil.ProxyRequest) {
	state, ok := pr.In.Context().Value(gatewayStateKey{}).(*gatewayReqState)
	if !ok {
		return
	}
	out := pr.Out
	out.URL.Scheme = state.route.upstream.Scheme
	out.URL.Host = state.route.upstream.Host
	out.URL.Path = state.upstreamPath
	out.URL.RawPath = ""
	out.URL.RawQuery = pr.In.URL.RawQuery
	out.Host = state.route.upstream.Host

	// Drop every credential header the guest sent so a planted key inside the
	// sandbox never reaches the provider.
	stripGuestCredentials(out.Header, state.credHeader)
	out.Header.Set(state.credHeader, state.credValue)
	for k, v := range state.credExtra {
		out.Header.Set(k, v)
	}
	out.Header.Set("Accept-Encoding", "identity")
	out.Header.Del("Content-Encoding")
}

func (g *Gateway) modifyResponse(resp *http.Response) error {
	state, ok := resp.Request.Context().Value(gatewayStateKey{}).(*gatewayReqState)
	if !ok {
		return nil
	}
	wire := routeWire(state.route)
	var obs *usageObserver
	if shouldCountUsage(wire, state.method, state.upstreamPath, resp.StatusCode) {
		obs = newUsageObserver(wire, state.reqBytes, resp.Header.Get("Content-Type"))
	}
	onDone := func(down int64, u *TokenUsage) {
		if state.audited.Swap(true) {
			return
		}
		usageKind := ""
		var budgetLimit int64
		if u != nil {
			g.usage.Add(*u)
			budgetLimit = g.engine.ModelBudget()
			if u.Estimated {
				usageKind = "estimate"
			} else {
				usageKind = "reported"
			}
		}
		g.emitAudit(AuditEvent{
			Kind: "net", Host: state.route.upstreamHost, Port: state.route.upstreamPort,
			Mode: string(ModeGateway), Method: state.method, Path: state.redactedPath,
			Status: resp.StatusCode, Up: state.reqBytes, Down: down,
			Rule: state.decRule, Secret: state.credName, Decision: string(ActionAllow),
			Usage: u, UsageKind: usageKind, BudgetLimit: budgetLimit,
		})
	}
	if resp.Body == nil {
		onDone(0, nil)
		return nil
	}
	// For non-streaming responses from bound gateway hosts, scan for echoes and
	// newly minted credential strings (decoding gzip/deflate if upstream sent it).
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if g.mint != nil && !strings.Contains(ct, "text/event-stream") && resp.Body != http.NoBody {
		maxBytes := int64(MaxDecodedBodyBytes)
		capSpec, hasCap := gatewayResponseCapFrom(resp.Request.Context())
		if hasCap && capSpec.maxBytes > 0 && capSpec.maxBytes < maxBytes {
			maxBytes = capSpec.maxBytes
		}
		data, derr := WrapDecodedResponse(resp, maxBytes)
		if derr != nil {
			if hasCap && capSpec.onTooLarge != nil && errors.Is(derr, ErrBodyTooLarge) {
				capSpec.onTooLarge()
			}
			return fmt.Errorf("decode gateway response: %w", derr)
		}
		scanned, _, minted, merr := g.mint.ScanAndMintResponse(state.route.upstreamHost, data)
		if merr != nil {
			return fmt.Errorf("scan gateway response: %w", merr)
		}
		resp.Body = io.NopCloser(bytes.NewReader(scanned))
		resp.ContentLength = int64(len(scanned))
		resp.Header.Del("Content-Encoding")
		resp.Header.Set("Content-Length", strconv.Itoa(len(scanned)))
		if len(minted) > 0 {
			g.redactor.Merge(g.mint.RedactMapFor(minted))
			g.emitAudit(AuditEvent{
				Kind: "net", Host: state.route.upstreamHost, Port: state.route.upstreamPort,
				Mode: string(ModeGateway), Method: state.method, Path: state.redactedPath,
				Status: resp.StatusCode, Rule: "secret_minted", Secret: state.credName,
				Decision: string(ActionAllow), Minted: len(minted),
			})
		}
		var u *TokenUsage
		if obs != nil {
			obs.Write(scanned)
			res := obs.Finish()
			u = &res
		}
		onDone(int64(len(scanned)), u)
		return nil
	}
	wrapped, decompressed := newUsageReadCloser(resp.Body, resp.Header.Get("Content-Encoding"), obs, onDone)
	resp.Body = wrapped
	if decompressed {
		resp.Header.Del("Content-Encoding")
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
	}
	return nil
}

func (g *Gateway) handleProxyError(w http.ResponseWriter, r *http.Request, err error) {
	state, ok := r.Context().Value(gatewayStateKey{}).(*gatewayReqState)
	if !ok {
		http.Error(w, "egress gateway: upstream request failed. Try: retry the request or check the egress server logs", http.StatusBadGateway)
		return
	}
	status, decision := errHTTPStatus(err)
	if !state.audited.Swap(true) {
		g.emitAudit(AuditEvent{
			Kind: "net", Host: state.route.upstreamHost, Port: state.route.upstreamPort,
			Mode: string(ModeGateway), Method: state.method, Path: state.redactedPath,
			Status: status, Up: state.reqBytes, Rule: state.decRule,
			Secret: state.credName, Decision: decision, Why: err.Error(),
		})
	}
	wire := routeWire(state.route)
	msg := fmt.Sprintf("%s: upstream request to %s failed: %s. Try: check host network connectivity and TLS certificates", brand.Name, state.route.upstreamHost, err.Error())
	writeProviderError(w, wire, status, "api_error", msg)
}

func (g *Gateway) emitAudit(ev AuditEvent) {
	emitAuditEvent(g.audit, ev)
}
