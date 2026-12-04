package egress

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress/classify"
)

type activeClassifier struct {
	cl  *classify.Classifier
	gen uint64
}

func classifyHasPathRule(host string) bool {
	rs, err := classify.DefaultRules()
	if err != nil {
		return false
	}
	return rs.HasPathRule(host)
}

func (s *Server) activeClassifier() *activeClassifier {
	if s == nil {
		return nil
	}
	return s.classifierPtr.Load()
}

func (s *Server) classifier() *classify.Classifier {
	if ac := s.activeClassifier(); ac != nil {
		return ac.cl
	}
	return nil
}

func (s *Server) swapClassifier(next *activeClassifier) {
	s.classifierMu.Lock()
	old := s.classifierPtr.Swap(next)
	s.classifierMu.Unlock()
	if old != nil && old.cl != nil && (next == nil || old.cl != next.cl) {
		old.cl.Close()
	}
}

func (s *Server) initClassifier(opts ServerOptions) error {
	gen := s.Engine.ReloadGen()
	if opts.Classifier != nil {
		s.swapClassifier(&activeClassifier{cl: opts.Classifier, gen: gen})
		return nil
	}
	genCell := new(atomic.Uint64)
	genCell.Store(gen)
	cl, err := s.buildClassifierFor(s.Engine.Unknown(), s.Engine.ClassifierConfig(), opts.Judge, opts.JudgeTLS, opts.TransparentJudgeWait, genCell)
	if err != nil {
		return err
	}
	if cl != nil {
		s.swapClassifier(&activeClassifier{cl: cl, gen: gen})
	} else {
		s.swapClassifier(nil)
	}
	return nil
}

func (s *Server) buildClassifierFor(
	unknown UnknownAction,
	rawCfg api.ClassifierConfig,
	overrideJudge classify.Judge,
	judgeTLS *tls.Config,
	transparentWait time.Duration,
	genCell *atomic.Uint64,
) (*classify.Classifier, error) {
	if unknown != UnknownClassify {
		return nil, nil
	}
	cfg, err := api.ValidateClassifierConfig(rawCfg, true)
	if err != nil {
		return nil, err
	}
	judge := overrideJudge
	if judge == nil {
		judge, err = s.buildConfiguredJudge(cfg, judgeTLS)
		if err != nil {
			return nil, err
		}
	}
	var rdapClient *http.Client
	if cfg.RDAPEnabled() {
		rdapClient = s.buildRDAPClient()
	}
	cl, err := classify.New(classify.Options{
		Config:          cfg,
		Session:         s.classifierSession,
		RDAPClient:      rdapClient,
		Judge:           judge,
		AllowedHosts:    s.Engine.AllowedHostsSnapshot,
		TransparentWait: transparentWait,
		OnLateAllow: func(ev classify.LateAllowEvent) {
			s.handleLateClassifierAllow(genCell.Load(), ev)
		},
		OnUnavailable: s.handleJudgeUnavailable,
	})
	if err != nil {
		if rdapClient != nil {
			rdapClient.CloseIdleConnections()
		}
		if overrideJudge == nil {
			if closer, ok := judge.(interface{ Close() }); ok {
				closer.Close()
			}
		}
		return nil, err
	}
	return cl, nil
}

func (s *Server) buildRDAPClient() *http.Client {
	return &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext:         s.Dialer.DialContext,
			Proxy:               nil,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			IdleConnTimeout:     classifierIdleConnTimeout,
			TLSHandshakeTimeout: 10 * time.Second,
		},
		CheckRedirect: classify.CheckRDAPRedirect,
	}
}

func (s *Server) handleLateClassifierAllow(gen uint64, ev classify.LateAllowEvent) {
	target := formatHostPortTarget(ev.Host, ev.Port)
	if ev.Scope == api.ClassifierScopeSession {
		if _, applied, err := s.Engine.AllowIfGen(target, gen); err != nil || !applied {
			return
		}
	} else {
		if applied, err := s.Engine.AllowOnceIfGen(target, 1, gen); err != nil || !applied {
			return
		}
	}
	if s.Holds != nil {
		s.Holds.ReconcilePolicy(false)
	}
	s.emitAudit(AuditEvent{
		Kind: "net", Host: ev.Host, Port: ev.Port, Mode: string(ModeSplice),
		Rule: ev.Rule, Decision: string(ActionAllow), Why: ev.Reason,
	})
}

func (s *Server) handleJudgeUnavailable(reason string) {
	s.emitAudit(AuditEvent{
		Kind: "net", Host: "", Rule: "judge_unavailable",
		Decision: "error", Why: reason,
	})
}

func (s *Server) finalizeClassifierAllow(
	ac *activeClassifier,
	host string,
	port int,
	res classify.Result,
) (*policySnapshot, string, string, bool) {
	if s.activeClassifier() != ac || s.Engine.ReloadGen() != ac.gen {
		return nil, "policy_changed", s.Engine.DenyHint(host, port), false
	}
	target := formatHostPortTarget(host, port)
	if res.Scope == api.ClassifierScopeSession {
		snap, applied, err := s.Engine.AllowIfGen(target, ac.gen)
		if err != nil {
			return nil, "lock", err.Error(), false
		}
		if !applied {
			return nil, "policy_changed", s.Engine.DenyHint(host, port), false
		}
		return snap, "", "", true
	}
	if _, err := s.Engine.CheckAllowable(target); err != nil {
		return nil, "lock", err.Error(), false
	}
	cur := s.Engine.snap.Load()
	if s.activeClassifier() != ac || cur.reloadGen != ac.gen || cur.unknown != UnknownClassify {
		return nil, "policy_changed", s.Engine.DenyHint(host, port), false
	}
	if dec := s.Engine.Decide(Request{Host: host, Port: port}); dec.Action != ActionAllow && dec.Rule != "unknown:classify" {
		return nil, dec.Rule, s.Engine.DenyHint(host, port), false
	}
	return cur, "", "", true
}

type classifiedOutcome struct {
	decision  Decision
	denyBody  string
	allowed   bool
	deferHold bool
	waitCap   bool
}

func (s *Server) evaluateClassified(
	ctx context.Context,
	ac *activeClassifier,
	host string,
	port int,
	mode, method, redactedPath string,
	transparent bool,
	deadline time.Time,
) classifiedOutcome {
	res := ac.cl.Classify(ctx, classify.Input{
		Host: host, Port: port, Method: method, Path: redactedPath, Transparent: transparent, Deadline: deadline,
	})
	switch res.Decision {
	case classify.DecisionAllow:
		decSnap, denyRule, denyWhy, ok := s.finalizeClassifierAllow(ac, host, port, res)
		if !ok {
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
				Status: http.StatusForbidden, Rule: denyRule, Decision: string(ActionDeny), Why: denyWhy,
			})
			return classifiedOutcome{denyBody: denyWhy}
		}
		outMode := Mode(mode)
		if outMode != ModeHTTP {
			outMode = ModeSplice
			if ic, _ := s.Engine.ShouldIntercept(host, port); ic {
				outMode = ModeIntercept
			}
		}
		ac.cl.MarkReached(host)
		return classifiedOutcome{
			decision: Decision{Action: ActionAllow, Mode: outMode, Rule: res.Rule, Why: res.Why, snap: decSnap},
			allowed:  true,
		}

	case classify.DecisionDeny:
		body := s.Engine.DenyHint(host, port)
		if res.Why != "" {
			body = res.Why + ". " + body
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
			Status: http.StatusForbidden, Rule: res.Rule, Decision: string(ActionDeny), Why: res.Why,
		})
		return classifiedOutcome{denyBody: body}

	default:
		if ac.cl.UnsureAction() == api.ClassifierUnsureAsk && s.Holds != nil {
			return classifiedOutcome{deferHold: true, waitCap: res.WaitTimedOut}
		}
		body := s.Engine.DenyHint(host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
			Status: http.StatusForbidden, Rule: res.Rule, Decision: string(ActionDeny), Why: res.Why,
		})
		return classifiedOutcome{denyBody: body}
	}
}

func (s *Server) classifyExplicit(
	ctx context.Context,
	host string,
	port int,
	mode, method, redactedPath string,
) (Decision, string, bool) {
	ac := s.activeClassifier()
	if ac == nil || ac.cl == nil || s.Engine.ReloadGen() != ac.gen {
		body := s.Engine.DenyHint(host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
			Status: http.StatusForbidden, Rule: "unknown:classify", Decision: string(ActionDeny), Why: body,
		})
		return Decision{Action: ActionDeny, Rule: "unknown:classify", Why: body}, body, false
	}
	out := s.evaluateClassified(ctx, ac, host, port, mode, method, redactedPath, false, time.Time{})
	if out.allowed {
		return out.decision, "", true
	}
	if out.deferHold {
		return s.waitExplicitHold(ctx, host, port, mode, method, redactedPath)
	}
	return Decision{}, out.denyBody, false
}

func (s *Server) classifyTransparent(
	ctx context.Context,
	clientConn net.Conn,
	host string,
	port int,
) (Decision, bool) {
	ac := s.activeClassifier()
	if ac == nil || ac.cl == nil || s.Engine.ReloadGen() != ac.gen {
		body := s.Engine.DenyHint(host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice),
			Status: http.StatusForbidden, Rule: "unknown:classify", Decision: string(ActionDeny),
			Why: body,
		})
		s.refuseTransparent(ctx, clientConn, host, port, body)
		return Decision{}, false
	}
	deadline := time.Now().Add(ac.cl.TransparentWait())
	out := s.evaluateClassified(ctx, ac, host, port, string(ModeSplice), "", "", true, deadline)
	if out.allowed {
		return out.decision, true
	}
	if out.deferHold {
		rem := time.Until(deadline)
		if out.waitCap || rem <= 0 {
			return s.openTransparentHoldNoWait(ctx, clientConn, host, port)
		}
		return s.waitTransparentHoldWithCap(ctx, clientConn, host, port, rem)
	}
	s.refuseTransparent(ctx, clientConn, host, port, out.denyBody)
	return Decision{}, false
}

func (s *Server) openTransparentHoldNoWait(ctx context.Context, clientConn net.Conn, host string, port int) (Decision, bool) {
	res := s.Holds.OpenWithoutWaiting(host, port)
	switch res.Outcome {
	case HoldAllowed, HoldAllowedOnce:
		mode, ok := s.resolveHeldMode(host, port, ModeSplice, res.Rule)
		if !ok {
			body := s.Engine.DenyHint(host, port)
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: string(ModeSplice),
				Status: http.StatusForbidden, Rule: "method_path", Decision: string(ActionDeny), Why: body,
			})
			s.refuseTransparent(ctx, clientConn, host, port, body)
			return Decision{}, false
		}
		return Decision{Action: ActionAllow, Mode: mode, Rule: res.Rule, snap: res.snap}, true
	case HoldTimedOut:
		body := HoldWaitHint(s.Engine.Session(), host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice),
			Status: http.StatusForbidden, Rule: "unknown:ask", Decision: "hold", Why: body,
		})
		s.refuseTransparent(ctx, clientConn, host, port, body)
		return Decision{}, false
	default:
		body := s.Engine.DenyHint(host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice),
			Status: http.StatusForbidden, Rule: res.Rule, Decision: string(ActionDeny), Why: body,
		})
		s.refuseTransparent(ctx, clientConn, host, port, body)
		return Decision{}, false
	}
}

func (s *Server) refuseTransparent(ctx context.Context, clientConn net.Conn, host string, port int, body string) {
	if port == 443 {
		s.serveTransparent403(ctx, clientConn, host, body)
		return
	}
	closeStreamRefused(clientConn)
}

func classifierConfigEqual(a, b api.ClassifierConfig) bool {
	if a.RDAPEnabled() != b.RDAPEnabled() {
		return false
	}
	a.RDAP = nil
	b.RDAP = nil
	return a == b
}

func (s *Server) checkClassifierPath(host, method, path, decRule, tunnelRule string) (Decision, bool) {
	cl := s.classifier()
	fixed, denied := classifierPathDeny(s.Engine, cl, host, method, path, decRule, tunnelRule)
	if !denied {
		return Decision{}, false
	}
	cl.RecordRefusal(host)
	return Decision{Action: ActionDeny, Rule: "classify:" + fixed.Step, Why: fixed.Reason}, true
}

func classifierPathDeny(eng *Engine, cl *classify.Classifier, host, method, path, decRule, tunnelRule string) (classify.FixedCheckResult, bool) {
	if !shouldCheckClassifierPath(eng, cl, decRule, tunnelRule) {
		return classify.FixedCheckResult{}, false
	}
	return cl.CheckPath(host, method, path)
}

func shouldCheckClassifierPath(eng *Engine, cl *classify.Classifier, decRule, tunnelRule string) bool {
	if eng == nil || cl == nil {
		return false
	}
	// An explicit method/path allow, session grant or consumed scoped --once
	// grant lifts the fixed path deny (spec 7.8).
	isScopedGrant := strings.HasPrefix(decRule, "allow:") ||
		strings.HasPrefix(decRule, "grant:") ||
		(strings.HasPrefix(decRule, "once:") && !strings.HasPrefix(decRule, "once:scope:"))
	if isScopedGrant && (strings.Contains(decRule, "/") || strings.Contains(decRule, " ")) {
		return false
	}
	return strings.HasPrefix(decRule, "classify:") || strings.HasPrefix(tunnelRule, "classify:") || eng.Unknown() == UnknownClassify
}

func (s *Server) resetClassifierRefusals() {
	if cl := s.classifier(); cl != nil {
		cl.ResetRefusals()
	}
}
