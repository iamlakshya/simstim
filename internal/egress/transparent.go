package egress

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
)

// HandleTransparent handles a transparent TCP flow (for example from a microvm
// guest) whose destination host (or synthetic DNS IP) and port come from the
// stream header. It enforces policy, address checks, and port-443 SNI/ECH
// checks.
func (s *Server) HandleTransparent(ctx context.Context, clientConn net.Conn, rawHost string, port int) {
	defer func() { _ = clientConn.Close() }()

	host := rawHost
	if addr, err := netip.ParseAddr(rawHost); err == nil {
		if mapped, ok := s.DNS.LookupSynthetic(addr); ok {
			host = mapped
		}
	}
	normHost, err := normalizeHost(host)
	if err != nil || port < 1 || port > 65535 {
		if _, hit := s.checkDecoyHost(host, port, string(ModeSplice), ""); hit {
			return
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: rawHost, Port: port, Mode: string(ModeSplice),
			Status: http.StatusBadRequest, Rule: "invalid", Decision: string(ActionDeny),
			Why: "invalid transparent stream header",
		})
		return
	}
	if _, hit := s.checkDecoyHost(normHost, port, string(ModeSplice), ""); hit {
		return
	}

	dec, ok := s.resolveTransparentDecision(ctx, clientConn, normHost, port)
	if !ok {
		return
	}
	if cl := s.classifier(); cl != nil {
		cl.MarkReached(normHost)
	}

	if dec.Mode != ModeIntercept {
		if used, limit, ok := s.checkUploadBudget(normHost); !ok {
			s.auditUploadBudget(normHost, port, string(ModeSplice), "", "", 0, 0, used, limit)
			return
		}
	}

	addrs, err := s.Dialer.resolveAndCheck(ctx, normHost, port, decisionAllowsExplicitIP(dec))
	if err != nil {
		status, decision := errHTTPStatus(err)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: normHost, Port: port, Mode: string(ModeSplice),
			Status: status, Rule: "range", Decision: decision, Why: err.Error(),
		})
		return
	}

	var replay []byte
	if port == 443 || dec.Mode == ModeIntercept {
		b, ok := s.peekTransparentClientHello(ctx, clientConn, normHost, port, dec)
		if !ok {
			return
		}
		replay = b
		if dec.Mode == ModeIntercept {
			s.serveInterceptTransparent(ctx, clientConn, replay, normHost, port, dec, addrs)
			return
		}
	}

	upstream, dialedAddr, err := s.Dialer.DialChecked(ctx, addrs, port)
	if err != nil {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: normHost, Port: port, Mode: string(ModeSplice),
			Status: http.StatusBadGateway, Rule: dec.Rule, Decision: "error", Why: err.Error(),
		})
		return
	}
	defer func() { _ = upstream.Close() }()
	if len(replay) > 0 {
		if _, exceeded, used, limit := s.UploadBudget.Consume(normHost, int64(len(replay))); exceeded {
			s.auditUploadBudget(normHost, port, string(ModeSplice), "", "", 0, 0, used, limit)
			return
		}
	}
	flowCtx, flowCancel := context.WithCancel(ctx)
	defer flowCancel()
	unregister, allowed := s.registerFlow(&activeFlow{
		kind:        flowSplice,
		host:        normHost,
		port:        port,
		addrs:       []netip.Addr{dialedAddr},
		oneShot:     isOneShotDecision(dec),
		explicitIP:  decisionAllowsExplicitIP(dec),
		decidedSnap: dec.snap,
		cancel:      flowCancel,
		closers:     []io.Closer{clientConn, upstream},
	})
	if !allowed {
		return
	}
	defer unregister()
	if len(replay) > 0 {
		if _, err := upstream.Write(replay); err != nil {
			s.emitAudit(AuditEvent{
				Kind: "net", Host: normHost, Port: port, Mode: string(ModeSplice),
				Status: http.StatusBadGateway, Rule: dec.Rule, Decision: "error", Why: err.Error(),
			})
			return
		}
	}
	up, down, budgetHit := spliceConnsWithBudget(flowCtx, clientConn, upstream, normHost, s.UploadBudget)
	totalUp := int64(len(replay)) + up
	if budgetHit {
		_, used, limit, _ := s.UploadBudget.Remaining(normHost)
		s.auditUploadBudget(normHost, port, string(ModeSplice), "", "", totalUp, down, used, limit)
		return
	}
	s.emitAudit(AuditEvent{
		Kind: "net", Host: normHost, Port: port, Mode: string(ModeSplice),
		Status: http.StatusOK, Up: totalUp, Down: down,
		Rule: dec.Rule, Decision: auditDecision(dec),
	})
}

func (s *Server) peekTransparentClientHello(ctx context.Context, clientConn net.Conn, normHost string, port int, dec Decision) ([]byte, bool) {
	ch, b, peekErr := PeekClientHello(ctx, clientConn, s.sniTimeout)
	if peekErr == nil {
		if _, hit := s.checkDecoyHost(ch.ServerName, port, string(dec.Mode), ""); hit {
			return nil, false
		}
		peekErr = CheckClientHello(ch, normHost)
	}
	if peekErr != nil {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: normHost, Port: port, Mode: string(dec.Mode),
			Status: http.StatusForbidden, Rule: "sni", Decision: string(ActionDeny), Why: peekErr.Error(),
		})
		return nil, false
	}
	return b, true
}

func (s *Server) resolveTransparentDecision(ctx context.Context, clientConn net.Conn, normHost string, port int) (Decision, bool) {
	dec := s.Engine.DecideForFlow(Request{Host: normHost, Port: port})
	if dec.Action != ActionAllow && s.shouldInterceptDeniedDecoy(normHost, port) {
		s.serveDeniedDecoyTransparent(ctx, clientConn, normHost, port, dec)
		return Decision{}, false
	}
	if dec.Action != ActionAllow && dec.Rule == "unknown:classify" {
		return s.classifyTransparent(ctx, clientConn, normHost, port)
	}
	if dec.Action != ActionAllow && dec.Rule == "unknown:ask" && s.Holds != nil {
		return s.waitTransparentHold(ctx, clientConn, normHost, port)
	}
	if dec.Action != ActionAllow {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: normHost, Port: port, Mode: string(ModeSplice),
			Status: http.StatusForbidden, Rule: dec.Rule, Decision: string(ActionDeny), Why: dec.Why,
		})
		return Decision{}, false
	}
	return dec, true
}
