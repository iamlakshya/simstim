package egress

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress/classify"
)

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

func (s *Server) classifier() *classify.Classifier {
	if s == nil {
		return nil
	}
	return s.classifierPtr.Load()
}

func (s *Server) swapClassifier(next *classify.Classifier) {
	s.classifierMu.Lock()
	old := s.classifierPtr.Swap(next)
	s.classifierMu.Unlock()
	if old != nil && old != next {
		old.Close()
	}
}

func (s *Server) initClassifier(opts ServerOptions) error {
	if opts.Classifier != nil {
		s.swapClassifier(opts.Classifier)
		return nil
	}
	cl, err := s.buildClassifierFor(s.Engine.Unknown(), s.Engine.ClassifierConfig(), opts.Judge, opts.JudgeTLS, opts.TransparentJudgeWait)
	if err != nil {
		return err
	}
	s.swapClassifier(cl)
	return nil
}

func (s *Server) buildClassifierFor(
	unknown UnknownAction,
	rawCfg api.ClassifierConfig,
	overrideJudge classify.Judge,
	judgeTLS *tls.Config,
	transparentWait time.Duration,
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
		OnLateAllow:     s.handleLateClassifierAllow,
		OnUnavailable:   s.handleJudgeUnavailable,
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

func (s *Server) handleLateClassifierAllow(ev classify.LateAllowEvent) {
	target := formatHostPortTarget(ev.Host, ev.Port)
	if _, err := s.Engine.CheckAllowable(target); err != nil {
		return
	}
	if ev.Scope == api.ClassifierScopeSession {
		if err := s.Engine.Allow(target); err != nil {
			return
		}
		s.markClassifierGranted(ev.Host)
	} else {
		if err := s.Engine.AllowOnce(target, 1); err != nil {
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

func (s *Server) classifyExplicit(
	ctx context.Context,
	host string,
	port int,
	mode, method, redactedPath string,
) (Decision, string, bool) {
	cl := s.classifier()
	if cl == nil {
		body := s.Engine.DenyHint(host, port)
		return Decision{Action: ActionDeny, Rule: "unknown:classify", Why: body}, body, false
	}
	res := cl.Classify(ctx, classify.Input{
		Host: host, Port: port, Method: method, Path: redactedPath, Transparent: false,
	})
	switch res.Decision {
	case classify.DecisionAllow:
		target := formatHostPortTarget(host, port)
		if _, err := s.Engine.CheckAllowable(target); err != nil {
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: mode, Method: method, Path: redactedPath,
				Status: http.StatusForbidden, Rule: "lock", Decision: string(ActionDeny), Why: err.Error(),
			})
			return Decision{}, err.Error(), false
		}
		if res.Scope == api.ClassifierScopeSession {
			if err := s.Engine.Allow(target); err == nil {
				s.markClassifierGranted(host)
			}
		}
		outMode := Mode(mode)
		if outMode != ModeHTTP {
			outMode = ModeSplice
			if ic, _ := s.Engine.ShouldIntercept(host, port); ic {
				outMode = ModeIntercept
			}
		}
		cl.MarkReached(host)
		return Decision{Action: ActionAllow, Mode: outMode, Rule: res.Rule, Why: res.Why, snap: s.Engine.snap.Load()}, "", true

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
		if cl.UnsureAction() == api.ClassifierUnsureAsk && s.Holds != nil {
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
	cl := s.classifier()
	if cl == nil {
		s.emitAudit(AuditEvent{
			Kind: "net", Host: host, Port: port, Mode: string(ModeSplice),
			Status: http.StatusForbidden, Rule: "unknown:classify", Decision: string(ActionDeny),
			Why: s.Engine.DenyHint(host, port),
		})
		return Decision{}, false
	}
	res := cl.Classify(ctx, classify.Input{
		Host: host, Port: port, Transparent: true,
	})
	switch res.Decision {
	case classify.DecisionAllow:
		target := formatHostPortTarget(host, port)
		if _, err := s.Engine.CheckAllowable(target); err != nil {
			s.emitAudit(AuditEvent{
				Kind: "net", Host: host, Port: port, Mode: string(ModeSplice),
				Status: http.StatusForbidden, Rule: "lock", Decision: string(ActionDeny), Why: err.Error(),
			})
			return Decision{}, false
		}
		if res.Scope == api.ClassifierScopeSession {
			if err := s.Engine.Allow(target); err == nil {
				s.markClassifierGranted(host)
			}
		}
		mode := ModeSplice
		if ic, _ := s.Engine.ShouldIntercept(host, port); ic {
			mode = ModeIntercept
		}
		cl.MarkReached(host)
		return Decision{Action: ActionAllow, Mode: mode, Rule: res.Rule, Why: res.Why, snap: s.Engine.snap.Load()}, true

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
		if cl.UnsureAction() == api.ClassifierUnsureAsk && s.Holds != nil {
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
