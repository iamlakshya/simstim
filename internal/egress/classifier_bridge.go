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

// ClassifierConfig returns the active [classifier] configuration.
func (e *Engine) ClassifierConfig() api.ClassifierConfig {
	return e.snap.Load().classifier
}

// AllowedHostsSnapshot returns every explicitly allowed host pattern (allows,
// grants, agent hosts and preset hosts) for Step 2 lookalike comparisons.
func (e *Engine) AllowedHostsSnapshot() []string {
	s := e.snap.Load()
	var out []string
	add := func(list []rule) {
		for _, r := range list {
			if r.Host != "" {
				out = append(out, r.Host)
			}
		}
	}
	add(s.allows)
	add(s.grants)
	add(s.agentRules)
	add(s.presetList)
	return out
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
	return classify.New(classify.Options{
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
}

func (s *Server) buildRDAPClient() *http.Client {
	return &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext:     s.Dialer.DialContext,
			Proxy:           nil,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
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
		s.markClassifierGranted(ev.Host)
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
		s.markClassifierGranted(host)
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

func (s *Server) classifyExplicit(
	ctx context.Context,
	host string,
	port int,
	mode, method, redactedPath string,
) (Decision, string, bool) {
	ac := s.activeClassifier()
	if ac == nil || ac.cl == nil || s.Engine.ReloadGen() != ac.gen {
		body := s.Engine.DenyHint(host, port)
		return Decision{Action: ActionDeny, Rule: "unknown:classify", Why: body}, body, false
	}
	res := ac.cl.Classify(ctx, classify.Input{
		Host: host, Port: port, Method: method, Path: redactedPath, Transparent: false,
	})
	switch res.Decision {
	case classify.DecisionAllow:
		decSnap, denyRule, denyWhy, ok := s.finalizeClassifierAllow(ac, host, port, res)
		if !ok {
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
				Status: http.StatusForbidden, Rule: denyRule, Decision: string(ActionDeny), Why: denyWhy,
			})
			return Decision{}, denyWhy, false
		}
		outMode := Mode(mode)
		if outMode != ModeHTTP {
			outMode = ModeSplice
			if ic, _ := s.Engine.ShouldIntercept(host, port); ic {
				outMode = ModeIntercept
			}
		}
		ac.cl.MarkReached(host)
		return Decision{Action: ActionAllow, Mode: outMode, Rule: res.Rule, Why: res.Why, snap: decSnap}, "", true

	case classify.DecisionDeny:
		body := s.Engine.DenyHint(host, port)
		if res.Why != "" {
			body = res.Why + ". " + body
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
			Status: http.StatusForbidden, Rule: res.Rule, Decision: string(ActionDeny), Why: res.Why,
		})
		return Decision{}, body, false

	default:
		if ac.cl.UnsureAction() == api.ClassifierUnsureAsk && s.Holds != nil {
			return s.waitExplicitHold(ctx, host, port, mode, method, redactedPath)
		}
		body := s.Engine.DenyHint(host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
			Status: http.StatusForbidden, Rule: res.Rule, Decision: string(ActionDeny), Why: res.Why,
		})
		return Decision{}, body, false
	}
}

func (s *Server) classifyTransparent(
	ctx context.Context,
	clientConn net.Conn,
	host string,
	port int,
) (Decision, bool) {
	ac := s.activeClassifier()
	if ac == nil || ac.cl == nil || s.Engine.ReloadGen() != ac.gen {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice),
			Status: http.StatusForbidden, Rule: "unknown:classify", Decision: string(ActionDeny),
			Why: s.Engine.DenyHint(host, port),
		})
		return Decision{}, false
	}
	res := ac.cl.Classify(ctx, classify.Input{
		Host: host, Port: port, Transparent: true,
	})
	switch res.Decision {
	case classify.DecisionAllow:
		decSnap, denyRule, denyWhy, ok := s.finalizeClassifierAllow(ac, host, port, res)
		if !ok {
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: string(ModeSplice),
				Status: http.StatusForbidden, Rule: denyRule, Decision: string(ActionDeny), Why: denyWhy,
			})
			s.refuseTransparent(ctx, clientConn, host, port, denyWhy)
			return Decision{}, false
		}
		mode := ModeSplice
		if ic, _ := s.Engine.ShouldIntercept(host, port); ic {
			mode = ModeIntercept
		}
		ac.cl.MarkReached(host)
		return Decision{Action: ActionAllow, Mode: mode, Rule: res.Rule, Why: res.Why, snap: decSnap}, true

	case classify.DecisionDeny:
		body := s.Engine.DenyHint(host, port)
		if res.Why != "" {
			body = res.Why + ". " + body
		}
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice),
			Status: http.StatusForbidden, Rule: res.Rule, Decision: string(ActionDeny), Why: res.Why,
		})
		s.refuseTransparent(ctx, clientConn, host, port, body)
		return Decision{}, false

	default:
		if ac.cl.UnsureAction() == api.ClassifierUnsureAsk && s.Holds != nil {
			if res.WaitTimedOut {
				return s.openTransparentHoldNoWait(ctx, clientConn, host, port)
			}
			return s.waitTransparentHold(ctx, clientConn, host, port)
		}
		body := s.Engine.DenyHint(host, port)
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice),
			Status: http.StatusForbidden, Rule: res.Rule, Decision: string(ActionDeny), Why: res.Why,
		})
		s.refuseTransparent(ctx, clientConn, host, port, body)
		return Decision{}, false
	}
}

func (s *Server) openTransparentHoldNoWait(ctx context.Context, clientConn net.Conn, host string, port int) (Decision, bool) {
	res := s.Holds.OpenWithoutWaiting(host, port)
	switch res.Outcome {
	case HoldAllowed, HoldAllowedOnce:
		mode := ModeSplice
		if ic, _ := s.Engine.ShouldIntercept(host, port); ic {
			mode = ModeIntercept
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

func (s *Server) markClassifierGranted(host string) {
	s.classifierGrantMu.Lock()
	if s.classifierGrants == nil {
		s.classifierGrants = map[string]bool{}
	}
	s.classifierGrants[strings.ToLower(strings.TrimSuffix(host, "."))] = true
	s.classifierGrantMu.Unlock()
}

func (s *Server) clearClassifierGrants() {
	s.classifierGrantMu.Lock()
	s.classifierGrants = map[string]bool{}
	s.classifierGrantMu.Unlock()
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
	if !s.shouldCheckClassifierPath(cl, host, decRule, tunnelRule) {
		return Decision{}, false
	}
	fixed, denied := cl.CheckPath(host, method, path)
	if !denied {
		return Decision{}, false
	}
	cl.RecordRefusal(host)
	return Decision{Action: ActionDeny, Rule: "classify:" + fixed.Step, Why: fixed.Reason}, true
}

func (s *Server) shouldCheckClassifierPath(cl *classify.Classifier, host, decRule, tunnelRule string) bool {
	if cl == nil {
		return false
	}
	// An explicit method/path grant lifts the fixed path deny (spec 7.8).
	if (strings.HasPrefix(decRule, "allow:") || strings.HasPrefix(decRule, "grant:")) &&
		(strings.Contains(decRule, "/") || strings.Contains(decRule, " ")) {
		return false
	}
	if strings.HasPrefix(decRule, "classify:") || strings.HasPrefix(tunnelRule, "classify:") || s.Engine.Unknown() == UnknownClassify {
		return true
	}
	s.classifierGrantMu.RLock()
	granted := s.classifierGrants[strings.ToLower(strings.TrimSuffix(host, "."))]
	s.classifierGrantMu.RUnlock()
	return granted
}

func (s *Server) resetClassifierRefusals() {
	if cl := s.classifier(); cl != nil {
		cl.ResetRefusals()
	}
}
