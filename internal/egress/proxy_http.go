package egress

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/elazarl/goproxy"
)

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
			http.Error(w, "egress proxy: direct non-proxy requests are not allowed. Try: send proxy requests with a full http:// URL or CONNECT, or use "+GatewayPathPrefix+"<route>", http.StatusForbidden)
		})
	}
	p.OnRequest().HandleConnectFunc(s.handleConnect)
	p.OnRequest().DoFunc(s.handleHTTPRequest)
	p.OnResponse().DoFunc(s.handleHTTPResponse)
	return p
}

type httpAuditMeta struct {
	host       string
	port       int
	method     string
	path       string
	rule       string
	decision   string
	secretName string
	boundHost  bool
	upReader   *uploadBudgetReader
	flow       *activeFlow
	unregFlow  func()
}

func (s *Server) handleHTTPRequest(r *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
	normHost, port, canon, redactedPath, denyResp := s.prepareHTTPRequest(r)
	if denyResp != nil {
		return r, denyResp
	}

	dec := s.Engine.DecideHTTPForFlow(Request{
		Host: normHost, Port: port, Method: canon.Method, Path: canon.Path, Header: r.Header,
	})
	fromHold := false
	if dec.Action != ActionAllow && dec.Rule == "unknown:classify" {
		var body string
		var ok bool
		dec, body, ok = s.classifyExplicit(r.Context(), normHost, port, string(ModeHTTP), canon.Method, redactedPath)
		if !ok {
			drainSmallBody(r)
			return r, textResponse(r, http.StatusForbidden, body+"\n")
		}
		fromHold = true
	} else if dec.Action != ActionAllow && dec.Rule == "unknown:ask" && s.Holds != nil {
		var body string
		var ok bool
		dec, body, ok = s.waitExplicitHold(r.Context(), normHost, port, string(ModeHTTP), canon.Method, redactedPath)
		if !ok {
			drainSmallBody(r)
			return r, textResponse(r, http.StatusForbidden, body+"\n")
		}
		fromHold = true
	}
	// A hold answered with a method/path-scoped allow or --once rule wakes
	// waiting HTTP flows without checking their method/path; re-evaluate now
	// so non-matching requests are denied without consuming a scoped --once.
	if fromHold && dec.Action == ActionAllow && isScopedHoldRule(dec.Rule) {
		dec = s.Engine.DecideHTTPForFlow(Request{
			Host: normHost, Port: port, Method: canon.Method, Path: canon.Path, Header: r.Header,
		})
	}
	if dec.Action != ActionAllow {
		drainSmallBody(r)
		body := dec.Why
		if body == "" {
			body = s.denyBody(normHost, port, dec)
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: normHost, Port: port, Mode: string(ModeHTTP), Method: canon.Method,
			Path: redactedPath, Status: http.StatusForbidden, Rule: dec.Rule,
			Decision: string(ActionDeny), Why: dec.Why,
		})
		return r, textResponse(r, http.StatusForbidden, body+"\n")
	}
	if denyResp := s.checkHTTPClassifierPath(r, normHost, port, canon, redactedPath, dec.Rule); denyResp != nil {
		return r, denyResp
	}

	inspectedBody, hasInspectedBody, sdec, denyResp := s.checkHTTPService(r, normHost, port, dec, canon, redactedPath)
	if denyResp != nil {
		return r, denyResp
	}
	if sdec.Rule != "" {
		dec.Rule = sdec.Rule
		dec.snap = sdec.snap
	}

	if gdec := s.Registry.CheckRequest(r.Context(), normHost, canon.Method, canon.Path, canon.WireRawPath, r.Header.Get("User-Agent")); !gdec.Allowed {
		drainSmallBody(r)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: normHost, Port: port, Mode: string(ModeHTTP), Method: canon.Method,
			Path: redactedPath, Status: http.StatusForbidden, Rule: gdec.Rule,
			Decision: string(ActionDeny), Why: gdec.Why,
		})
		return r, textResponse(r, http.StatusForbidden, gdec.Why+"\n")
	}

	if !sdec.SkipUploadLimit {
		if used, limit, ok := s.checkUploadBudget(normHost); !ok {
			body := uploadBudgetMessage(s.Engine.Session(), normHost, used, limit)
			s.auditUploadBudget(normHost, port, string(ModeHTTP), r.Method, redactedPath, 0, 0, used, limit)
			return r, textResponse(r, http.StatusForbidden, body+"\n")
		}
	}

	addrs, err := s.Dialer.resolveAndCheck(r.Context(), normHost, port, decisionAllowsExplicitIP(dec))
	if err != nil {
		status, decision := errHTTPStatus(err)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: normHost, Port: port, Mode: string(ModeHTTP), Method: r.Method,
			Path: redactedPath, Status: status, Rule: "range", Decision: decision, Why: err.Error(),
		})
		return r, textResponse(r, status, err.Error()+"\n")
	}

	secName, boundHost, secResp := s.applyHTTPBoundSecrets(r, normHost, port, canon.Method, redactedPath)
	if secResp != nil {
		return r, secResp
	}
	if hasInspectedBody {
		r.Body = io.NopCloser(bytes.NewReader(inspectedBody))
		r.ContentLength = int64(len(inspectedBody))
		r.TransferEncoding = nil
		r.Header.Del("Content-Encoding")
		r.Header.Set("Content-Length", strconv.Itoa(len(inspectedBody)))
	}

	var upReader *uploadBudgetReader
	if !sdec.SkipUploadLimit && r.Body != nil && s.UploadBudget != nil && s.UploadBudget.Limit() > 0 {
		upReader = &uploadBudgetReader{rc: r.Body, budget: s.UploadBudget, host: normHost}
		r.Body = upReader
	}
	flowCtx, flowCancel := context.WithCancel(r.Context())
	reqFlow := &activeFlow{
		kind:        flowHTTP,
		host:        normHost,
		port:        port,
		addrs:       addrs,
		method:      canon.Method,
		path:        canon.Path,
		oneShot:     isOneShotDecision(dec),
		explicitIP:  decisionAllowsExplicitIP(dec),
		decidedSnap: dec.snap,
		cancel:      flowCancel,
	}
	unreg, ok := s.registerFlow(reqFlow)
	if !ok {
		flowCancel()
		return r, s.policyUpdateDenyResponse(r, normHost, port, canon, redactedPath)
	}
	r = r.WithContext(withCheckedAddrs(flowCtx, addrs))
	ctx.UserData = httpAuditMeta{
		host: normHost, port: port, method: canon.Method, path: redactedPath,
		rule: dec.Rule, decision: auditDecision(dec), secretName: secName, boundHost: boundHost, upReader: upReader,
		flow: reqFlow, unregFlow: func() { unreg(); flowCancel() },
	}
	return r, nil
}

func (s *Server) prepareHTTPRequest(r *http.Request) (string, int, CanonRequest, string, *http.Response) {
	if r.URL.Scheme != "http" && r.URL.Scheme != "https" {
		if why, hit := s.checkDecoyHost(r.URL.Host, 0, string(ModeHTTP), r.Method); hit {
			return "", 0, CanonRequest{}, "", textResponse(r, http.StatusForbidden, why+"\n")
		}
		err := fmt.Errorf("egress: unsupported proxy scheme %q. Try: use http or https", r.URL.Scheme)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: r.URL.Host, Mode: string(ModeHTTP), Method: r.Method,
			Path: s.Redactor.Path(r.URL.Path), Status: http.StatusForbidden,
			Rule: "invalid", Decision: string(ActionDeny), Why: err.Error(),
		})
		return "", 0, CanonRequest{}, "", textResponse(r, http.StatusForbidden, err.Error()+"\n")
	}
	normHost, port, err := parseURLHostPort(r.URL.Host, r.URL.Scheme)
	if err != nil {
		if why, hit := s.checkDecoyHost(r.URL.Host, 0, string(ModeHTTP), r.Method); hit {
			return "", 0, CanonRequest{}, "", textResponse(r, http.StatusForbidden, why+"\n")
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: r.URL.Host, Mode: string(ModeHTTP), Method: r.Method,
			Path: s.Redactor.Path(r.URL.Path), Status: http.StatusBadRequest,
			Rule: "invalid", Decision: string(ActionDeny), Why: err.Error(),
		})
		return "", 0, CanonRequest{}, "", textResponse(r, http.StatusBadRequest, err.Error()+"\n")
	}
	allowSlash := !s.Engine.HasPathRule(normHost, port)
	canon, err := CanonicalizeRequest(r, normHost, port, r.URL.Scheme, allowSlash)
	if err != nil {
		if status, why, blocked := s.checkRequestDecoy(r, normHost, port, string(ModeHTTP), r.Method, s.Redactor.Path(r.URL.Path), false); blocked {
			return "", 0, CanonRequest{}, "", textResponse(r, status, why+"\n")
		}
		status, rule := http.StatusBadRequest, "smuggle"
		if errors.Is(err, ErrQueryTooLong) {
			status, rule = http.StatusRequestURITooLong, "query_too_long"
		} else if errors.Is(err, ErrHostMismatch) {
			rule = "host_mismatch"
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: normHost, Port: port, Mode: string(ModeHTTP), Method: r.Method,
			Path: s.Redactor.Path(r.URL.Path), Status: status,
			Rule: rule, Decision: string(ActionDeny), Why: err.Error(),
		})
		return "", 0, CanonRequest{}, "", textResponse(r, status, err.Error()+"\n")
	}
	u := *canon.URL
	r.URL = &u
	r.Host = u.Host

	redactedPath := s.Redactor.Path(canon.Path)
	if status, why, blocked := s.checkRequestDecoy(r, normHost, port, string(ModeHTTP), canon.Method, redactedPath, true); blocked {
		return "", 0, CanonRequest{}, "", textResponse(r, status, why+"\n")
	}
	return normHost, port, canon, redactedPath, nil
}

func (s *Server) checkHTTPService(r *http.Request, host string, port int, dec Decision, canon CanonRequest, redactedPath string) ([]byte, bool, ServiceDecision, *http.Response) {
	var (
		bodyBytes []byte
		hasBody   bool
	)
	if s.Engine.needsServiceBodyForDecision(dec, host, canon.Method, canon.Path) {
		var berr error
		bodyBytes, berr = decodeBoundedHeaderBody(r.Body, r.Header, MaxDecodedBodyBytes)
		if r.Body != nil {
			_ = r.Body.Close()
		}
		if berr != nil {
			status := http.StatusBadRequest
			if errors.Is(berr, ErrBodyTooLarge) {
				status = http.StatusRequestEntityTooLarge
			}
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: string(ModeHTTP), Method: canon.Method,
				Path: redactedPath, Status: status, Rule: "service:body", Decision: string(ActionDeny), Why: berr.Error(),
			})
			return nil, false, ServiceDecision{}, textResponse(r, status, berr.Error()+"\n")
		}
		hasBody = true
	}
	sdec := s.Engine.checkServiceForDecision(dec, host, port, canon.Method, canon.Path, bodyBytes)
	if !sdec.Allowed {
		if !hasBody {
			drainSmallBody(r)
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeHTTP), Method: canon.Method,
			Path: redactedPath, Status: http.StatusForbidden, Rule: sdec.Rule, Decision: string(ActionDeny), Why: sdec.Why,
		})
		return nil, false, sdec, textResponse(r, http.StatusForbidden, sdec.Why+"\n")
	}
	return bodyBytes, hasBody, sdec, nil
}

func (s *Server) applyHTTPBoundSecrets(r *http.Request, host string, port int, method, redactedPath string) (string, bool, *http.Response) {
	boundHost := s.Mint != nil && s.Mint.HasBoundHost(host)
	secName := ""
	if s.Mint != nil {
		var serr error
		secName, serr = s.Mint.SwapRequestCredentials(host, r)
		if serr != nil {
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: string(ModeHTTP), Method: method,
				Path: redactedPath, Status: http.StatusForbidden, Rule: "secret_misuse", Decision: string(ActionDeny), Why: serr.Error(),
			})
			return "", boundHost, textResponse(r, http.StatusForbidden, serr.Error()+"\n")
		}
	}
	if boundHost {
		r.Header.Set("Accept-Encoding", "identity")
	}
	return secName, boundHost, nil
}

func (s *Server) httpUploadBudgetRefusal(resp *http.Response, ctx *goproxy.ProxyCtx, meta httpAuditMeta) *http.Response {
	if meta.upReader == nil {
		return nil
	}
	uploaded, used, limit, exceeded := meta.upReader.snapshot()
	if !exceeded && (resp != nil || !errors.Is(ctx.Error, errUploadBudgetExceeded)) {
		return nil
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	body := uploadBudgetMessage(s.Engine.Session(), meta.host, used, limit)
	s.auditUploadBudget(meta.host, meta.port, string(ModeHTTP), meta.method, meta.path, uploaded, 0, used, limit)
	return textResponse(ctx.Req, http.StatusForbidden, body+"\n")
}

func (s *Server) handleHTTPResponse(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
	meta, ok := ctx.UserData.(httpAuditMeta)
	if !ok {
		return resp
	}
	if refusal := s.httpUploadBudgetRefusal(resp, ctx, meta); refusal != nil {
		if meta.unregFlow != nil {
			meta.unregFlow()
		}
		return refusal
	}
	if resp == nil {
		return s.handleNilHTTPResponse(meta, ctx)
	}
	mintedCount, errResp := s.scanMintHTTPResponse(meta, resp, ctx)
	if errResp != nil {
		if meta.unregFlow != nil {
			meta.unregFlow()
		}
		return errResp
	}
	upBytes := func() int64 {
		if meta.upReader != nil {
			if uploaded, _, _, _ := meta.upReader.snapshot(); uploaded > 0 {
				return uploaded
			}
		}
		if ctx.Req != nil && ctx.Req.ContentLength > 0 {
			return ctx.Req.ContentLength
		}
		return 0
	}
	if resp.Body == nil {
		if meta.unregFlow != nil {
			meta.unregFlow()
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: meta.host, Port: meta.port, Mode: string(ModeHTTP),
			Method: meta.method, Path: meta.path, Status: resp.StatusCode,
			Up: upBytes(), Rule: meta.rule, Secret: meta.secretName, Decision: meta.decision, Minted: mintedCount,
		})
		return resp
	}
	meta.flow.addCloser(resp.Body)
	resp.Body = &auditReadCloser{
		ReadCloser: resp.Body,
		onDone: func(down int64) {
			if meta.unregFlow != nil {
				meta.unregFlow()
			}
			s.emitAudit(AuditEvent{
				Kind: "net", Host: meta.host, Port: meta.port, Mode: string(ModeHTTP),
				Method: meta.method, Path: meta.path, Status: resp.StatusCode,
				Up: upBytes(), Down: down, Rule: meta.rule, Secret: meta.secretName, Decision: meta.decision, Minted: mintedCount,
			})
		},
	}
	return resp
}

func (s *Server) checkHTTPClassifierPath(r *http.Request, host string, port int, canon CanonRequest, redactedPath, decRule string) *http.Response {
	if denyDec, denied := s.checkClassifierPath(host, canon.Method, canon.Path, decRule, ""); denied {
		drainSmallBody(r)
		body := s.Engine.DenyHint(host, port)
		if denyDec.Why != "" {
			body = denyDec.Why + ". " + body
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeHTTP), Method: canon.Method,
			Path: redactedPath, Status: http.StatusForbidden, Rule: denyDec.Rule,
			Decision: string(ActionDeny), Why: denyDec.Why,
		})
		return textResponse(r, http.StatusForbidden, body+"\n")
	}
	if cl := s.classifier(); cl != nil {
		cl.MarkReached(host)
	}
	return nil
}

func (s *Server) handleNilHTTPResponse(meta httpAuditMeta, ctx *goproxy.ProxyCtx) *http.Response {
	if meta.unregFlow != nil {
		meta.unregFlow()
	}
	why := "upstream error"
	status, decision := http.StatusBadGateway, "error"
	if ctx.Error != nil {
		why = ctx.Error.Error()
		status, decision = errHTTPStatus(ctx.Error)
	}
	s.emitAudit(AuditEvent{
		Kind: "net", Host: meta.host, Port: meta.port, Mode: string(ModeHTTP),
		Method: meta.method, Path: meta.path, Status: status,
		Rule: meta.rule, Decision: decision, Why: why,
	})
	return textResponse(ctx.Req, status, why+"\n")
}

func (s *Server) scanMintHTTPResponse(meta httpAuditMeta, resp *http.Response, ctx *goproxy.ProxyCtx) (int, *http.Response) {
	if !meta.boundHost || s.Mint == nil || resp.Body == nil || resp.Body == http.NoBody {
		return 0, nil
	}
	data, derr := WrapDecodedResponse(resp, MaxDecodedBodyBytes)
	if derr != nil {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: meta.host, Port: meta.port, Mode: string(ModeHTTP),
			Method: meta.method, Path: meta.path, Status: http.StatusBadGateway,
			Rule: meta.rule, Secret: meta.secretName, Decision: "error", Why: derr.Error(),
		})
		return 0, textResponse(ctx.Req, http.StatusBadGateway, derr.Error()+"\n")
	}
	scanned, _, minted, merr := s.Mint.ScanAndMintResponse(meta.host, data)
	if merr != nil {
		return 0, textResponse(ctx.Req, http.StatusBadGateway, merr.Error()+"\n")
	}
	resp.Body = io.NopCloser(bytes.NewReader(scanned))
	resp.ContentLength = int64(len(scanned))
	resp.Header.Del("Content-Encoding")
	resp.Header.Set("Content-Length", strconv.Itoa(len(scanned)))
	if len(minted) == 0 {
		return 0, nil
	}
	s.Redactor.Merge(s.Mint.RedactMapFor(minted))
	s.emitAudit(AuditEvent{
		Kind: "net", Host: meta.host, Port: meta.port, Mode: string(ModeHTTP),
		Method: meta.method, Path: meta.path, Status: resp.StatusCode,
		Rule: "secret_minted", Secret: meta.secretName, Decision: string(ActionAllow), Minted: len(minted),
	})
	return len(minted), nil
}

func (s *Server) policyUpdateDenyResponse(r *http.Request, host string, port int, canon CanonRequest, redactedPath string) *http.Response {
	curDec := s.Engine.DecideHTTP(Request{
		Host: host, Port: port, Method: canon.Method, Path: canon.Path, Header: r.Header,
	})
	rule, why := "policy_update", "denied by policy update"
	body := s.denyBody(host, port, curDec)
	if curDec.Action != ActionAllow {
		if curDec.Rule != "" {
			rule = curDec.Rule
		}
		if curDec.Why != "" {
			why = curDec.Why
		}
	} else if !s.Engine.NeedsServiceBody(host, canon.Method, canon.Path) {
		if sdec := s.Engine.CheckServiceRequest(host, port, canon.Method, canon.Path, nil); !sdec.Allowed {
			rule, why = sdec.Rule, sdec.Why
			if sdec.Why != "" {
				body = sdec.Why
			}
		}
	}
	s.emitAudit(AuditEvent{
		Kind: "net", Host: host, Port: port, Mode: string(ModeHTTP), Method: canon.Method,
		Path: redactedPath, Status: http.StatusForbidden, Rule: rule,
		Decision: string(ActionDeny), Why: why,
	})
	return textResponse(r, http.StatusForbidden, body+"\n")
}
