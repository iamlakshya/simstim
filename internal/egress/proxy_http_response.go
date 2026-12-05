package egress

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/elazarl/goproxy"
)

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
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if s.wrapSwitchingProtocolsResponse(resp, ctx, meta, upBytes, mintedCount) {
			return resp
		}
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

func (s *Server) wrapSwitchingProtocolsResponse(resp *http.Response, ctx *goproxy.ProxyCtx, meta httpAuditMeta, upBytes func() int64, mintedCount int) bool {
	rw, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		return false
	}
	var budget *UploadBudget
	if !meta.skipUploadLimit {
		budget = s.UploadBudget
	}
	auditRW := &auditReadWriteCloser{
		ReadWriteCloser: rw,
		budget:          budget,
		host:            meta.host,
		onDone: func(up, down, used, limit int64, budgetHit bool) {
			if meta.unregFlow != nil {
				meta.unregFlow()
			}
			if budgetHit {
				s.auditUploadBudget(meta.host, meta.port, string(ModeHTTP), meta.method, meta.path, upBytes()+up, down, used, limit)
				return
			}
			s.emitAudit(AuditEvent{
				Kind: "net", Host: meta.host, Port: meta.port, Mode: string(ModeHTTP),
				Method: meta.method, Path: meta.path, Status: resp.StatusCode,
				Up: upBytes() + up, Down: down, Rule: meta.rule, Secret: meta.secretName, Decision: meta.decision, Minted: mintedCount,
			})
		},
	}
	meta.flow.addCloser(auditRW)
	if ctx.Req != nil {
		if trk := httpUpgradeTrackerFrom(ctx.Req.Context()); trk != nil {
			trk.setUpgrade(auditRW, meta.flow)
		}
	}
	resp.Body = auditRW
	return true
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
	return textResponse(ctx.Req, status, formatUpstreamHTTPFailure(meta.host, ctx.Error)+"\n")
}

func formatUpstreamHTTPFailure(host string, err error) string {
	if err == nil {
		return "egress: upstream request to " + host + " failed. Try: Check upstream connectivity and TLS certificates."
	}
	msg := err.Error()
	if strings.Contains(msg, "Try:") {
		return msg
	}
	return "egress: upstream request to " + host + " failed: " + msg + ". Try: Check upstream connectivity and TLS certificates."
}

func (s *Server) scanMintHTTPResponse(meta httpAuditMeta, resp *http.Response, ctx *goproxy.ProxyCtx) (int, *http.Response) {
	if resp.StatusCode == http.StatusSwitchingProtocols || isEventStreamResponse(resp) || !meta.boundHost || s.Mint == nil || resp.Body == nil || resp.Body == http.NoBody {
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
		s.emitAudit(AuditEvent{
			Kind: "net", Host: meta.host, Port: meta.port, Mode: string(ModeHTTP),
			Method: meta.method, Path: meta.path, Status: http.StatusBadGateway,
			Rule: meta.rule, Secret: meta.secretName, Decision: "error", Why: merr.Error(),
		})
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
	} else if fixed, denied := classifierPathDeny(s.Engine, s.classifier(), host, canon.Method, canon.Path, curDec.Rule, ""); denied {
		rule, why = "classify:"+fixed.Step, fixed.Reason
		if fixed.Reason != "" {
			body = fixed.Reason + ". " + s.Engine.DenyHint(host, port)
		}
	} else if !s.Engine.NeedsServiceBody(host, canon.Method, canon.Path) || pushGrantDenied(s.Engine, host, canon.Method, canon.Path) {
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
