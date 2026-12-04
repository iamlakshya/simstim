package egress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"time"
)

func (s *Server) buildInterceptProxy(tr *http.Transport) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport:      tr,
		FlushInterval:  -1, // stream SSE and chunked responses immediately
		Rewrite:        s.rewriteInterceptRequest,
		ModifyResponse: s.modifyInterceptResponse,
		ErrorHandler:   s.handleInterceptError,
	}
}

func (s *Server) hijackInterceptConnect(ctx context.Context, clientConn net.Conn, host string, port int, dec Decision, addrs []netip.Addr) {
	defer func() { _ = clientConn.Close() }()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	ch, replay, err := PeekClientHello(ctx, clientConn, s.sniTimeout)
	if err == nil {
		if _, hit := s.checkDecoyHost(ch.ServerName, port, string(ModeIntercept), http.MethodConnect); hit {
			return
		}
		err = CheckClientHello(ch, host)
	}
	if err != nil {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeIntercept), Method: http.MethodConnect,
			Status: http.StatusForbidden, Rule: "sni", Decision: string(ActionDeny), Why: err.Error(),
		})
		return
	}
	s.serveInterceptTLS(ctx, &replayConn{Conn: clientConn, buf: bytes.NewReader(replay)}, host, port, dec, addrs)
}

func (s *Server) serveInterceptTransparent(ctx context.Context, clientConn net.Conn, replay []byte, host string, port int, dec Decision, addrs []netip.Addr) {
	s.serveInterceptTLS(ctx, &replayConn{Conn: clientConn, buf: bytes.NewReader(replay)}, host, port, dec, addrs)
}

func (s *Server) serveInterceptTLS(ctx context.Context, rawConn net.Conn, host string, port int, tunnelDec Decision, initialAddrs []netip.Addr) {
	tlsConn, err := s.handshakeInterceptTLS(ctx, rawConn, host)
	if err != nil {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeIntercept),
			Status: http.StatusForbidden, Rule: "tls", Decision: string(ActionDeny), Why: err.Error(),
		})
		return
	}
	defer func() { _ = tlsConn.Close() }()

	target := interceptTarget{
		host:      host,
		port:      port,
		tunnelDec: tunnelDec,
	}
	s.serveInterceptHTTPConn(ctx, tlsConn, interceptConnConfig{
		host:        host,
		port:        port,
		idleTimeout: 60 * time.Second,
		beforeServe: func(_ context.Context, connCancel context.CancelFunc) (func(), bool) {
			return s.registerFlow(&activeFlow{
				kind: flowInterceptConn, host: host, port: port, addrs: initialAddrs,
				oneShot: isOneShotDecision(tunnelDec), explicitIP: decisionAllowsExplicitIP(tunnelDec), decidedSnap: tunnelDec.snap,
				cancel: connCancel, closers: []io.Closer{tlsConn},
			})
		},
		handle: func(w http.ResponseWriter, r *http.Request, _ context.CancelFunc) {
			s.serveInterceptedRequest(w, r, target, initialAddrs, tlsConn)
		},
	})
}

func (s *Server) serveInterceptedRequest(w http.ResponseWriter, r *http.Request, target interceptTarget, initialAddrs []netip.Addr, conn io.Closer) {
	allowSlash := !s.Engine.HasPathRule(target.host, target.port)
	canon, err := CanonicalizeRequest(r, target.host, target.port, target.upstreamScheme(), allowSlash)
	if err != nil {
		if status, why, blocked := s.checkRequestDecoy(r, target.host, target.port, string(ModeIntercept), r.Method, s.Redactor.Path(r.URL.Path), false); blocked {
			http.Error(w, why, status)
			return
		}
		status := http.StatusBadRequest
		rule := "smuggle"
		if errors.Is(err, ErrQueryTooLong) {
			status = http.StatusRequestURITooLong
			rule = "query_too_long"
		} else if errors.Is(err, ErrHostMismatch) {
			rule = "host_mismatch"
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: target.host, Port: target.port, Mode: string(ModeIntercept),
			Method: r.Method, Path: s.Redactor.Path(r.URL.Path),
			Status: status, Rule: rule, Decision: string(ActionDeny), Why: err.Error(),
		})
		http.Error(w, err.Error(), status)
		return
	}

	redactedPath := s.Redactor.Path(canon.Path)
	if status, why, blocked := s.checkRequestDecoy(r, target.host, target.port, string(ModeIntercept), canon.Method, redactedPath, true); blocked {
		http.Error(w, why, status)
		return
	}
	dec, ok := s.decideInterceptRequest(w, r, target, canon, redactedPath)
	if !ok {
		return
	}

	inspectedBody, hasInspectedBody, sdec, ok := s.checkInterceptService(w, r, target, dec, canon, redactedPath)
	if !ok {
		return
	}
	if sdec.Rule != "" {
		dec.Rule = sdec.Rule
		dec.snap = sdec.snap
	}

	if gdec := s.Registry.CheckRequest(r.Context(), target.host, canon.Method, canon.Path, canon.WireRawPath, r.Header.Get("User-Agent")); !gdec.Allowed {
		drainSmallBody(r)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: target.host, Port: target.port, Mode: string(ModeIntercept),
			Method: canon.Method, Path: redactedPath,
			Status: http.StatusForbidden, Rule: gdec.Rule, Decision: string(ActionDeny), Why: gdec.Why,
		})
		http.Error(w, gdec.Why, http.StatusForbidden)
		return
	}

	if !sdec.SkipUploadLimit {
		if used, limit, ok := s.checkUploadBudget(target.host); !ok {
			drainSmallBody(r)
			body := uploadBudgetMessage(s.Engine.Session(), target.host, used, limit)
			s.auditUploadBudget(target.host, target.port, string(ModeIntercept), canon.Method, redactedPath, 0, 0, used, limit)
			http.Error(w, body, http.StatusForbidden)
			return
		}
	}

	explicitIP := decisionAllowsExplicitIP(dec) || decisionAllowsExplicitIP(target.tunnelDec)
	addrs, resErr := s.resolveOrCheckInterceptAddrs(r.Context(), target.host, target.port, initialAddrs, explicitIP)
	if resErr != nil {
		drainSmallBody(r)
		status, decision := errHTTPStatus(resErr)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: target.host, Port: target.port, Mode: string(ModeIntercept),
			Method: canon.Method, Path: redactedPath,
			Status: status, Rule: "range", Decision: decision, Why: resErr.Error(),
		})
		http.Error(w, resErr.Error(), status)
		return
	}

	state := &interceptReqState{
		host:            target.host,
		port:            target.port,
		canon:           canon,
		redactedPath:    redactedPath,
		decRule:         dec.Rule,
		decAudit:        auditDecision(dec),
		boundHost:       s.Mint != nil && s.Mint.HasBoundHost(target.host),
		skipUploadLimit: sdec.SkipUploadLimit,
	}

	reqCtx, reqCancel := context.WithCancel(r.Context())
	defer reqCancel()
	reqFlow := &activeFlow{
		kind:        flowInterceptReq,
		host:        target.host,
		port:        target.port,
		addrs:       addrs,
		method:      canon.Method,
		path:        canon.Path,
		tunnelRule:  target.tunnelDec.Rule,
		oneShot:     isOneShotDecision(dec),
		explicitIP:  explicitIP,
		decidedSnap: dec.snap,
		cancel:      reqCancel,
		evicted:     &state.evicted,
	}
	state.flow = reqFlow
	unregisterReq, ok := s.registerFlow(reqFlow)
	if !ok {
		s.rejectInterceptPolicyChange(w, r, target.host, target.port, canon.Method, redactedPath)
		return
	}
	if r.ProtoMajor == 1 && conn != nil {
		// Closing the HTTP/1 TLS conn unblocks net/http's body mutex on eviction.
		reqFlow.addCloser(conn)
	}
	defer unregisterReq()

	reqCtx = withCheckedAddrs(reqCtx, addrs)
	reqCtx = context.WithValue(reqCtx, interceptStateKey{}, state)
	reqCopy := r.Clone(reqCtx)
	if s.Mint != nil {
		secName, serr := s.Mint.SwapRequestCredentials(target.host, reqCopy)
		if serr != nil {
			drainSmallBody(r)
			s.emitAudit(AuditEvent{
				Kind: "net", Host: target.host, Port: target.port, Mode: string(ModeIntercept),
				Method: canon.Method, Path: redactedPath,
				Status: http.StatusForbidden, Rule: "secret_misuse", Decision: string(ActionDeny), Why: serr.Error(),
			})
			http.Error(w, serr.Error(), http.StatusForbidden)
			return
		}
		state.secretName = secName
	}
	if hasInspectedBody {
		reqCopy.Body = io.NopCloser(bytes.NewReader(inspectedBody))
		reqCopy.ContentLength = int64(len(inspectedBody))
		reqCopy.TransferEncoding = nil
		reqCopy.Header.Del("Content-Encoding")
		reqCopy.Header.Set("Content-Length", strconv.Itoa(len(inspectedBody)))
		state.reqBytes = int64(len(inspectedBody))
	}
	if !sdec.SkipUploadLimit && reqCopy.Body != nil && s.UploadBudget != nil && s.UploadBudget.Limit() > 0 {
		state.upReader = &uploadBudgetReader{rc: reqCopy.Body, budget: s.UploadBudget, host: target.host}
		reqCopy.Body = state.upReader
	} else if !hasInspectedBody && reqCopy.ContentLength > 0 {
		state.reqBytes = reqCopy.ContentLength
	}
	s.interceptProxy.ServeHTTP(&flowHijackWriter{ResponseWriter: w, flow: reqFlow, hijacked: &state.hijacked}, reqCopy)
}

func (s *Server) decideInterceptRequest(
	w http.ResponseWriter,
	r *http.Request,
	target interceptTarget,
	canon CanonRequest,
	redactedPath string,
) (Decision, bool) {
	var dec Decision
	if target.reqDecided {
		dec = target.tunnelDec
	} else {
		dec = s.Engine.DecideHTTPForFlow(Request{
			Host:   target.host,
			Port:   target.port,
			Method: canon.Method,
			Path:   canon.Path,
			Header: r.Header,
		})
		if dec.Action != ActionAllow {
			if reused, ok := s.Engine.reuseTunnelDecision(dec, target.tunnelDec, target.host, target.port, canon.Method, canon.Path); ok {
				dec = reused
			}
		}
	}
	if dec.Action == ActionAllow {
		if denyDec, denied := s.checkClassifierPath(target.host, canon.Method, canon.Path, dec.Rule, target.tunnelDec.Rule); denied {
			dec = denyDec
		}
	}
	if dec.Action != ActionAllow {
		drainSmallBody(r)
		body := dec.Why
		if body == "" {
			body = s.denyBody(target.host, target.port, dec)
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: target.host, Port: target.port, Mode: string(ModeIntercept),
			Method: canon.Method, Path: redactedPath,
			Status: http.StatusForbidden, Rule: dec.Rule, Decision: string(ActionDeny), Why: dec.Why,
		})
		http.Error(w, body, http.StatusForbidden)
		return Decision{}, false
	}
	return dec, true
}

func (s *Server) checkInterceptService(
	w http.ResponseWriter,
	r *http.Request,
	target interceptTarget,
	dec Decision,
	canon CanonRequest,
	redactedPath string,
) ([]byte, bool, ServiceDecision, bool) {
	var (
		bodyBytes []byte
		hasBody   bool
	)
	if s.Engine.needsServiceBodyForDecision(dec, target.host, canon.Method, canon.Path) {
		var berr error
		if isGitReceivePackRequest(canon.Method, canon.Path) {
			var replay io.ReadCloser
			withBodyReadDeadline(r, false, func() {
				bodyBytes, replay, berr = peekReceivePackHeader(r.Body, r.Header)
			})
			if berr == nil {
				r.Body = replay
			} else if r.Body != nil {
				_ = r.Body.Close()
			}
		} else {
			withBodyReadDeadline(r, false, func() {
				bodyBytes, berr = decodeBoundedHeaderBody(r.Body, r.Header, MaxDecodedBodyBytes)
			})
			if r.Body != nil {
				_ = r.Body.Close()
			}
			hasBody = berr == nil
		}
		if berr != nil {
			status := http.StatusBadRequest
			if errors.Is(berr, ErrBodyTooLarge) {
				status = http.StatusRequestEntityTooLarge
			}
			s.emitAudit(AuditEvent{
				Kind: "net", Host: target.host, Port: target.port, Mode: string(ModeIntercept),
				Method: canon.Method, Path: redactedPath,
				Status: status, Rule: "service:body", Decision: string(ActionDeny), Why: berr.Error(),
			})
			http.Error(w, berr.Error(), status)
			return nil, false, ServiceDecision{}, false
		}
	}
	sdec := s.Engine.checkServiceForDecision(dec, target.host, target.port, canon.Method, canon.Path, bodyBytes)
	if !sdec.Allowed {
		if !hasBody {
			drainSmallBody(r)
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: target.host, Port: target.port, Mode: string(ModeIntercept),
			Method: canon.Method, Path: redactedPath,
			Status: http.StatusForbidden, Rule: sdec.Rule, Decision: string(ActionDeny), Why: sdec.Why,
		})
		http.Error(w, sdec.Why, http.StatusForbidden)
		return nil, false, sdec, false
	}
	return bodyBytes, hasBody, sdec, true
}

func (s *Server) modifyInterceptResponse(resp *http.Response) error {
	state, ok := resp.Request.Context().Value(interceptStateKey{}).(*interceptReqState)
	if !ok {
		return nil
	}
	if state.upReader != nil {
		if _, _, _, exceeded := state.upReader.snapshot(); exceeded {
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			return errUploadBudgetExceeded
		}
	}
	mintedCount := 0
	emit := func(upDelta, down int64) {
		if state.audited.Swap(true) {
			return
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: state.host, Port: state.port, Mode: string(ModeIntercept),
			Method: state.canon.Method, Path: state.redactedPath,
			Status: resp.StatusCode, Up: state.uploadedBytes() + upDelta, Down: down,
			Rule: state.decRule, Secret: state.secretName, Decision: state.decAudit,
			Minted: mintedCount,
		})
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if rw, ok := resp.Body.(io.ReadWriteCloser); ok {
			var budget *UploadBudget
			if !state.skipUploadLimit {
				budget = s.UploadBudget
			}
			auditRW := &auditReadWriteCloser{
				ReadWriteCloser: rw,
				budget:          budget,
				host:            state.host,
				onDone: func(up, down, used, limit int64, budgetHit bool) {
					if budgetHit {
						if !state.audited.Swap(true) {
							s.auditUploadBudget(state.host, state.port, string(ModeIntercept), state.canon.Method, state.redactedPath, state.uploadedBytes()+up, down, used, limit)
						}
						return
					}
					emit(up, down)
				},
			}
			state.flow.addCloser(auditRW)
			resp.Body = auditRW
			return nil
		}
		state.flow.addCloser(resp.Body)
		emit(0, 0)
		return nil
	}
	if state.boundHost && s.Mint != nil && !isEventStreamResponse(resp) && resp.Body != nil && resp.Body != http.NoBody {
		data, err := WrapDecodedResponse(resp, MaxDecodedBodyBytes)
		if err != nil {
			return fmt.Errorf("decode bound host response: %w", err)
		}
		scanned, _, minted, merr := s.Mint.ScanAndMintResponse(state.host, data)
		if merr != nil {
			return fmt.Errorf("scan bound host response: %w", merr)
		}
		resp.Body = io.NopCloser(bytes.NewReader(scanned))
		resp.ContentLength = int64(len(scanned))
		resp.Header.Del("Content-Encoding")
		resp.Header.Set("Content-Length", strconv.Itoa(len(scanned)))
		if len(minted) > 0 {
			mintedCount = len(minted)
			s.Redactor.Merge(s.Mint.RedactMapFor(minted))
			ids := make([]string, 0, len(minted))
			for _, m := range minted {
				ids = append(ids, m.PatternID)
			}
			s.emitAudit(AuditEvent{
				Kind: "net", Host: state.host, Port: state.port, Mode: string(ModeIntercept),
				Method: state.canon.Method, Path: state.redactedPath,
				Status: resp.StatusCode, Rule: "secret_minted", Secret: state.secretName,
				Decision: string(ActionAllow), Minted: mintedCount,
				Why: fmt.Sprintf("replaced %d minted credential(s): %v", mintedCount, ids),
			})
		}
	}
	if resp.Body == nil || resp.Body == http.NoBody {
		emit(0, 0)
		return nil
	}
	state.flow.addCloser(resp.Body)
	resp.Body = &auditReadCloser{
		ReadCloser: resp.Body,
		onDone:     func(down int64) { emit(0, down) },
	}
	return nil
}

func (s *Server) handleInterceptError(w http.ResponseWriter, r *http.Request, err error) {
	state, ok := r.Context().Value(interceptStateKey{}).(*interceptReqState)
	if !ok {
		http.Error(w, "egress intercept: upstream request failed. Try: retry the request or check the egress server logs", http.StatusBadGateway)
		return
	}
	if state.evicted.Load() {
		if !state.audited.Swap(true) {
			s.emitAudit(AuditEvent{
				Kind: "net", Host: state.host, Port: state.port, Mode: string(ModeIntercept),
				Method: state.canon.Method, Path: state.redactedPath,
				Status: http.StatusForbidden, Rule: "policy_changed", Decision: string(ActionDeny), Why: "closed by policy update",
			})
		}
		if state.hijacked.Load() {
			return
		}
		panic(http.ErrAbortHandler)
	}
	if state.upReader != nil {
		uploaded, used, limit, exceeded := state.upReader.snapshot()
		if exceeded || errors.Is(err, errUploadBudgetExceeded) {
			body := uploadBudgetMessage(s.Engine.Session(), state.host, used, limit)
			if !state.audited.Swap(true) {
				s.auditUploadBudget(state.host, state.port, string(ModeIntercept), state.canon.Method, state.redactedPath, uploaded, 0, used, limit)
			}
			if !state.hijacked.Load() {
				http.Error(w, body, http.StatusForbidden)
			}
			return
		}
	}
	status, decision := errHTTPStatus(err)
	if !state.audited.Swap(true) {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: state.host, Port: state.port, Mode: string(ModeIntercept),
			Method: state.canon.Method, Path: state.redactedPath,
			Status: status, Rule: state.decRule, Decision: decision, Why: err.Error(),
		})
	}
	if state.hijacked.Load() {
		return
	}
	http.Error(w, fmt.Sprintf("egress: upstream request to %s failed: %v. Try: check upstream connectivity and TLS certificates", state.host, err), status)
}
