package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/elazarl/goproxy"

	"github.com/iamlakshya/simstim/internal/egress/classify"
)

// ServerOptions configures an egress Server.
type ServerOptions struct {
	Engine               *Engine
	Addrs                *AddressPolicy
	Dialer               *SafeDialer
	Redactor             *Redactor
	Secrets              *SecretStore
	Mint                 *MintRegistry
	Usage                *UsageTracker
	UploadBudget         *UploadBudget
	CA                   *SessionCA  // optional override; nil generates a fresh per-session CA in memory
	UpstreamTLS          *tls.Config // optional test override; production uses verified system roots
	GatewayRoutes        []GatewayRouteConfig
	GatewayTLS           *tls.Config          // optional test override; production uses verified system roots
	RegistryGate         *RegistryGate        // optional pre-built registry gate override
	RegistryGateOpts     *RegistryGateOptions // optional registry gate configuration override
	Audit                AuditSink
	HoldSink             HoldSink
	HoldClock            HoldClock
	Holds                *HoldManager
	DNSMode              DNSMode
	SNITimeout           time.Duration
	NonproxyHandler      http.Handler // optional override for relative-path requests; nil mounts Gateway
	Classifier           *classify.Classifier
	ClassifierSession    classify.SessionContext
	Judge                classify.Judge // optional test override for classifier step 4
	JudgeTLS             *tls.Config    // optional test override for judge model HTTPS calls
	TransparentJudgeWait time.Duration  // optional test override for transparent 3s judge wait cap
}

// Server is the egress HTTP CONNECT proxy, plain HTTP forward proxy, model
// gateway, transparent flow handler and DNS policy responder for one walled
// session.
type Server struct {
	Engine       *Engine
	Addrs        *AddressPolicy
	Dialer       *SafeDialer
	Redactor     *Redactor
	Secrets      *SecretStore
	Mint         *MintRegistry
	Usage        *UsageTracker
	UploadBudget *UploadBudget
	CA           *SessionCA
	Holds        *HoldManager
	Registry     *RegistryGate
	Gateway      *Gateway
	DNS          *DNSHandler

	reloadMu          sync.Mutex
	classifierMu      sync.Mutex
	classifierPtr     atomic.Pointer[activeClassifier]
	audit             AuditSink
	sniTimeout        time.Duration
	proxy             *goproxy.ProxyHttpServer
	interceptProxy    *httputil.ReverseProxy
	flows             *flowTracker
	judgeKeys         *judgeKeyStore
	classifierSession classify.SessionContext
	judgeOverride     classify.Judge
	judgeTLS          *tls.Config
	transJudgeWait    time.Duration
	classifierGrantMu sync.RWMutex
	classifierGrants  map[string]bool
}

// NewServer builds a Server backed by elazarl/goproxy, crypto/tls SNI checks,
// safe single-lookup dialing and DNS policy enforcement.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.Engine == nil {
		return nil, errors.New("egress: ServerOptions.Engine is required. Try: construct an Engine with NewEngine")
	}
	addrs := opts.Addrs
	if addrs == nil {
		var err error
		addrs, err = NewAddressPolicy()
		if err != nil {
			return nil, err
		}
	}
	opts.Engine.SetAddressPolicy(addrs)
	dialer := opts.Dialer
	if dialer == nil {
		dialer = NewSafeDialer(addrs, opts.Engine)
	}
	redactor := opts.Redactor
	if redactor == nil {
		redactor = NewRedactor(nil)
	}
	secrets := opts.Secrets
	if secrets == nil {
		secrets = NewSecretStore()
	}
	mint := opts.Mint
	if mint == nil {
		var err error
		mint, err = NewMintRegistry()
		if err != nil {
			return nil, err
		}
	}
	if bh := mint.BoundHosts(); len(bh) > 0 {
		opts.Engine.RegisterBoundHosts(bh)
	}
	usage := opts.Usage
	if usage == nil {
		usage = NewUsageTracker()
	}
	uploadBudget := opts.UploadBudget
	if uploadBudget == nil {
		uploadBudget = NewUploadBudget(opts.Engine.UploadBudget())
	}
	ca := opts.CA
	if ca == nil {
		var err error
		ca, err = NewSessionCA()
		if err != nil {
			return nil, err
		}
	}
	holds := opts.Holds
	if holds == nil {
		holds = NewHoldManager(opts.Engine, HoldOptions{
			Clock:    opts.HoldClock,
			OnChange: opts.HoldSink,
		})
	}
	sniTimeout := opts.SNITimeout
	if sniTimeout <= 0 {
		sniTimeout = defaultSNITimeout
	}

	s := &Server{
		Engine:            opts.Engine,
		Addrs:             addrs,
		Dialer:            dialer,
		Redactor:          redactor,
		Secrets:           secrets,
		Mint:              mint,
		Usage:             usage,
		UploadBudget:      uploadBudget,
		CA:                ca,
		Holds:             holds,
		audit:             opts.Audit,
		sniTimeout:        sniTimeout,
		flows:             newFlowTracker(),
		judgeKeys:         &judgeKeyStore{},
		classifierSession: opts.ClassifierSession,
		judgeOverride:     opts.Judge,
		judgeTLS:          opts.JudgeTLS,
		transJudgeWait:    opts.TransparentJudgeWait,
		classifierGrants:  map[string]bool{},
	}
	s.DNS = NewDNSHandler(DNSOptions{
		Engine: opts.Engine,
		Addrs:  addrs,
		Dialer: dialer,
		Mode:   opts.DNSMode,
		Audit:  opts.Audit,
	})
	nonproxy := opts.NonproxyHandler
	if nonproxy == nil {
		routes := opts.GatewayRoutes
		if len(routes) == 0 {
			routes = DefaultGatewayRoutes(opts.Engine.snap.Load().agent)
		}
		gw, err := NewGateway(GatewayOptions{
			Engine:    opts.Engine,
			Dialer:    dialer,
			Secrets:   secrets,
			Mint:      mint,
			Usage:     usage,
			Redactor:  redactor,
			Audit:     opts.Audit,
			Routes:    routes,
			TLSConfig: opts.GatewayTLS,
		})
		if err != nil {
			return nil, err
		}
		s.Gateway = gw
		gw.flows = s.flows
		nonproxy = gw
	}
	s.proxy = s.buildProxy(nonproxy, opts.UpstreamTLS)
	s.interceptProxy = s.buildInterceptProxy(s.proxy.Tr)
	if opts.RegistryGate != nil {
		s.Registry = opts.RegistryGate
	} else {
		var rgOpts RegistryGateOptions
		if opts.RegistryGateOpts != nil {
			rgOpts = *opts.RegistryGateOpts
		}
		if rgOpts.Engine == nil {
			rgOpts.Engine = opts.Engine
		}
		if rgOpts.Transport == nil {
			rgOpts.Transport = s.proxy.Tr
		}
		rg, err := NewRegistryGate(rgOpts)
		if err != nil {
			s.Close()
			return nil, err
		}
		s.Registry = rg
	}
	if err := s.initClassifier(opts); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Close wipes any in-memory bound credentials and per-session CA keys held by
// the server.
func (s *Server) Close() {
	if s == nil {
		return
	}
	if s.flows != nil {
		s.flows.closeAll()
	}
	if s.Registry != nil {
		s.Registry.Close()
	}
	s.swapClassifier(nil)
	if s.judgeKeys != nil {
		s.judgeKeys.Close()
	}
	if s.Holds != nil {
		s.Holds.Close()
	}
	if s.Secrets != nil {
		s.Secrets.Close()
	}
	if s.Mint != nil {
		s.Mint.Close()
	}
	if s.CA != nil {
		s.CA.Close()
	}
}

func (s *Server) buildProxy(nonproxy http.Handler, upstreamTLS *tls.Config) *goproxy.ProxyHttpServer {
	p := goproxy.NewProxyHttpServer()
	p.Logger = noopLogger{}
	p.AllowHTTP2 = true
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if upstreamTLS != nil {
		tlsCfg = upstreamTLS.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		tlsCfg.InsecureSkipVerify = false
	}
	// Replace goproxy's default Transport (which skips TLS verification and
	// reads host proxy env vars) with our safe single-lookup Transport.
	p.Tr = &http.Transport{
		DialContext:           s.Dialer.DialContext,
		Proxy:                 nil,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if nonproxy != nil {
		p.NonproxyHandler = nonproxy
	} else {
		p.NonproxyHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "egress proxy: direct non-proxy requests are not allowed", http.StatusForbidden)
		})
	}
	p.OnRequest().HandleConnectFunc(s.handleConnect)
	p.OnRequest().DoFunc(s.handleHTTPRequest)
	p.OnResponse().DoFunc(s.handleHTTPResponse)
	return p
}

// ServeHTTP delegates explicit HTTP proxy and CONNECT requests to goproxy.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.proxy.ServeHTTP(w, r)
}

func (s *Server) handleConnect(host string, ctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
	normHost, port, err := parseConnectAuthority(host)
	if err != nil {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Mode: string(ModeSplice), Method: http.MethodConnect,
			Status: http.StatusBadRequest, Rule: "invalid", Decision: string(ActionDeny), Why: err.Error(),
		})
		ctx.Resp = textResponse(ctx.Req, http.StatusBadRequest, err.Error()+"\n") //nolint:bodyclose // goproxy writes and closes ctx.Resp.Body
		return goproxy.RejectConnect, host
	}

	dec := s.Engine.DecideForFlow(Request{Host: normHost, Port: port, Method: http.MethodConnect})
	if dec.Action != ActionAllow && dec.Rule == "unknown:classify" {
		var body string
		var ok bool
		dec, body, ok = s.classifyExplicit(ctx.Req.Context(), normHost, port, string(ModeSplice), http.MethodConnect, "")
		if !ok {
			ctx.Resp = textResponse(ctx.Req, http.StatusForbidden, body+"\n") //nolint:bodyclose // goproxy writes and closes ctx.Resp.Body
			return goproxy.RejectConnect, host
		}
	} else if dec.Action != ActionAllow && dec.Rule == "unknown:ask" && s.Holds != nil {
		var body string
		var ok bool
		dec, body, ok = s.waitExplicitHold(ctx.Req.Context(), normHost, port, string(ModeSplice), http.MethodConnect, "")
		if !ok {
			ctx.Resp = textResponse(ctx.Req, http.StatusForbidden, body+"\n") //nolint:bodyclose // goproxy writes and closes ctx.Resp.Body
			return goproxy.RejectConnect, host
		}
	}
	if dec.Action != ActionAllow {
		body := s.denyBody(normHost, port, dec)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: normHost, Port: port, Mode: string(ModeSplice), Method: http.MethodConnect,
			Status: http.StatusForbidden, Rule: dec.Rule, Decision: string(ActionDeny), Why: dec.Why,
		})
		ctx.Resp = textResponse(ctx.Req, http.StatusForbidden, body+"\n") //nolint:bodyclose // goproxy writes and closes ctx.Resp.Body
		return goproxy.RejectConnect, host
	}
	if cl := s.classifier(); cl != nil {
		cl.MarkReached(normHost)
	}

	if dec.Mode != ModeIntercept {
		if used, limit, ok := s.checkUploadBudget(normHost); !ok {
			body := uploadBudgetMessage(s.Engine.Session(), normHost, used, limit)
			s.auditUploadBudget(normHost, port, string(ModeSplice), http.MethodConnect, "", 0, 0, used, limit)
			ctx.Resp = textResponse(ctx.Req, http.StatusForbidden, body+"\n") //nolint:bodyclose // goproxy writes and closes ctx.Resp.Body
			return goproxy.RejectConnect, host
		}
	}

	addrs, err := s.Dialer.ResolveAndCheck(ctx.Req.Context(), normHost, port)
	if err != nil {
		status, decision := errHTTPStatus(err)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: normHost, Port: port, Mode: string(ModeSplice), Method: http.MethodConnect,
			Status: status, Rule: "range", Decision: decision, Why: err.Error(),
		})
		ctx.Resp = textResponse(ctx.Req, status, err.Error()+"\n") //nolint:bodyclose // goproxy writes and closes ctx.Resp.Body
		return goproxy.RejectConnect, host
	}

	if dec.Mode == ModeIntercept {
		return &goproxy.ConnectAction{
			Action: goproxy.ConnectHijack,
			Hijack: func(req *http.Request, clientConn net.Conn, _ *goproxy.ProxyCtx) {
				s.hijackInterceptConnect(req.Context(), clientConn, normHost, port, dec, addrs)
			},
		}, host
	}

	return &goproxy.ConnectAction{
		Action: goproxy.ConnectHijack,
		Hijack: func(req *http.Request, clientConn net.Conn, _ *goproxy.ProxyCtx) {
			s.hijackConnect(req.Context(), clientConn, normHost, port, dec, addrs)
		},
	}, host
}

func (s *Server) hijackConnect(ctx context.Context, clientConn net.Conn, host string, port int, dec Decision, addrs []netip.Addr) {
	defer func() { _ = clientConn.Close() }()

	if port == 443 {
		if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
		ch, replay, err := PeekClientHello(ctx, clientConn, s.sniTimeout)
		if err == nil {
			err = CheckClientHello(ch, host)
		}
		if err != nil {
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: string(ModeSplice), Method: http.MethodConnect,
				Status: http.StatusForbidden, Rule: "sni", Decision: string(ActionDeny), Why: err.Error(),
			})
			return
		}
		upstream, _, err := s.Dialer.DialChecked(ctx, addrs, port)
		if err != nil {
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: string(ModeSplice), Method: http.MethodConnect,
				Status: http.StatusBadGateway, Rule: dec.Rule, Decision: "error", Why: err.Error(),
			})
			return
		}
		defer func() { _ = upstream.Close() }()
		if _, exceeded, used, limit := s.UploadBudget.Consume(host, int64(len(replay))); exceeded {
			s.auditUploadBudget(host, port, string(ModeSplice), http.MethodConnect, "", 0, 0, used, limit)
			return
		}
		flowCtx, flowCancel := context.WithCancel(ctx)
		defer flowCancel()
		unregister, allowed := s.registerFlow(&activeFlow{
			kind:        flowSplice,
			host:        host,
			port:        port,
			oneShot:     isOneShotDecision(dec),
			decidedSnap: dec.snap,
			cancel:      flowCancel,
			closers:     []io.Closer{clientConn, upstream},
		})
		if !allowed {
			return
		}
		defer unregister()
		if _, err := upstream.Write(replay); err != nil {
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: string(ModeSplice), Method: http.MethodConnect,
				Status: http.StatusBadGateway, Rule: dec.Rule, Decision: "error", Why: err.Error(),
			})
			return
		}
		up, down, budgetHit := spliceConnsWithBudget(flowCtx, clientConn, upstream, host, s.UploadBudget)
		totalUp := int64(len(replay)) + up
		if budgetHit {
			_, used, limit, _ := s.UploadBudget.Remaining(host)
			s.auditUploadBudget(host, port, string(ModeSplice), http.MethodConnect, "", totalUp, down, used, limit)
			return
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice), Method: http.MethodConnect,
			Status: http.StatusOK, Up: totalUp, Down: down,
			Rule: dec.Rule, Decision: auditDecision(dec),
		})
		return
	}

	upstream, _, err := s.Dialer.DialChecked(ctx, addrs, port)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n"+err.Error()+"\n")
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice), Method: http.MethodConnect,
			Status: http.StatusBadGateway, Rule: dec.Rule, Decision: "error", Why: err.Error(),
		})
		return
	}
	defer func() { _ = upstream.Close() }()
	flowCtx, flowCancel := context.WithCancel(ctx)
	defer flowCancel()
	unregister, allowed := s.registerFlow(&activeFlow{
		kind:        flowSplice,
		host:        host,
		port:        port,
		oneShot:     isOneShotDecision(dec),
		decidedSnap: dec.snap,
		cancel:      flowCancel,
		closers:     []io.Closer{clientConn, upstream},
	})
	if !allowed {
		return
	}
	defer unregister()
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	up, down, budgetHit := spliceConnsWithBudget(flowCtx, clientConn, upstream, host, s.UploadBudget)
	if budgetHit {
		_, used, limit, _ := s.UploadBudget.Remaining(host)
		s.auditUploadBudget(host, port, string(ModeSplice), http.MethodConnect, "", up, down, used, limit)
		return
	}
	s.emitAudit(AuditEvent{
		Kind: "net", Host: host, Port: port, Mode: string(ModeSplice), Method: http.MethodConnect,
		Status: http.StatusOK, Up: up, Down: down,
		Rule: dec.Rule, Decision: auditDecision(dec),
	})
}
