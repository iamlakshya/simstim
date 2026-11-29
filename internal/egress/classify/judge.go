package classify

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

type inflightKey struct {
	host   string
	port   int
	method string
	path   string
}

type inflightCall struct {
	done   chan struct{}
	answer JudgeAnswer
	err    error
}

// Classifier runs the five-step destination classifier for one walled session
// (spec 7.8): normalise, fixed denies, facts, optional judge (with rate cap,
// 5-in-10m circuit breaker, 5s timeout, 3s transparent cap + late-answer rule
// install, and strict scope clamping), and unsure fallback.
type Classifier struct {
	cfg             api.ClassifierConfig
	session         SessionContext
	rules           *RuleSet
	facts           *FactsCollector
	judge           Judge
	allowedHosts    func() []string
	onLateAllow     func(LateAllowEvent)
	onUnavailable   func(reason string)
	judgeTimeout    time.Duration
	transparentWait time.Duration
	rateLimit       int
	maxScope        string
	unsure          string
	now             func() time.Time

	lifeCtx    context.Context
	lifeCancel context.CancelFunc
	bgWG       sync.WaitGroup

	unavailableOnce atomic.Bool

	mu       sync.Mutex
	closed   bool
	calls    []time.Time
	refusals map[string]time.Time // normalised host -> latest refusal time within window
	paused   bool
	inflight map[inflightKey]*inflightCall
}

// New constructs a Classifier from opts.
func New(opts Options) (*Classifier, error) {
	cfg, err := api.ValidateClassifierConfig(opts.Config, false)
	if err != nil {
		return nil, err
	}
	rs := opts.Rules
	if rs == nil {
		rs, err = DefaultRules()
		if err != nil {
			return nil, err
		}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	facts := opts.Facts
	if facts == nil {
		facts, err = NewFactsCollector(FactsOptions{
			RDAPEnabled: cfg.RDAPEnabled(),
			RDAPClient:  opts.RDAPClient,
			Popularity:  cfg.Popularity,
			Now:         nowFn,
		})
		if err != nil {
			return nil, err
		}
	}
	jTimeout, _, err := api.ParseClassifierTimeout(cfg.Timeout)
	if err != nil {
		return nil, err
	}
	tWait := opts.TransparentWait
	if tWait <= 0 {
		tWait = api.MaxClassifierTransparentWait
	}
	if tWait > jTimeout {
		tWait = jTimeout
	}
	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	return &Classifier{
		cfg: cfg,
		session: SessionContext{
			Agent:      strings.TrimSpace(opts.Session.Agent),
			Profile:    strings.TrimSpace(opts.Session.Profile),
			Repo:       strings.TrimSpace(opts.Session.Repo),
			Ecosystems: slices.Clone(opts.Session.Ecosystems),
			Task:       SanitiseReason(opts.Session.Task),
		},
		rules:           rs,
		facts:           facts,
		judge:           opts.Judge,
		allowedHosts:    opts.AllowedHosts,
		onLateAllow:     opts.OnLateAllow,
		onUnavailable:   opts.OnUnavailable,
		judgeTimeout:    jTimeout,
		transparentWait: tWait,
		rateLimit:       cfg.Rate,
		maxScope:        cfg.MaxScope,
		unsure:          cfg.Unsure,
		now:             nowFn,
		lifeCtx:         lifeCtx,
		lifeCancel:      lifeCancel,
		refusals:        map[string]time.Time{},
		inflight:        map[inflightKey]*inflightCall{},
	}, nil
}

// Close cancels any in-flight background judge calls and waits for them to end.
func (c *Classifier) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.lifeCancel()
	c.bgWG.Wait()
}

// UnsureAction returns the configured unsure action ("ask" or "deny").
func (c *Classifier) UnsureAction() string {
	if c == nil || c.unsure == "" {
		return api.DefaultClassifierUnsure
	}
	return c.unsure
}

// MaxScope returns the configured scope ceiling ("once" or "session").
func (c *Classifier) MaxScope() string {
	if c == nil || c.maxScope == "" {
		return api.DefaultClassifierMaxScope
	}
	return c.maxScope
}

// MarkReached notes that the session successfully reached host.
func (c *Classifier) MarkReached(host string) {
	if c == nil || c.facts == nil {
		return
	}
	c.facts.MarkReached(host)
}

// HasPathRule reports whether the fixed checks define a path-scoped deny rule
// for host (requiring TLS interception).
func (c *Classifier) HasPathRule(host string) bool {
	if c == nil || c.rules == nil {
		return false
	}
	return c.rules.HasPathRule(host)
}

// CheckPath evaluates Step 2 path-scoped fixed denies for an intercepted HTTP
// request on host.
func (c *Classifier) CheckPath(host, method, path string) (FixedCheckResult, bool) {
	if c == nil || c.rules == nil {
		return FixedCheckResult{}, false
	}
	return c.rules.CheckPath(host, method, path)
}

// RecordRefusal counts one refused host toward the 5-distinct-hosts-in-10-minute
// circuit breaker (spec 7.2). Repeated refused flows to the same normalised host
// within the window count as one refusal.
func (c *Classifier) RecordRefusal(host string) {
	if c == nil {
		return
	}
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if key == "" {
		return
	}
	c.mu.Lock()
	c.recordRefusalLocked(key, c.now())
	c.mu.Unlock()
}

// ResetRefusals clears the 5-in-10-minute refusal circuit breaker (called when
// the user runs a live policy command).
func (c *Classifier) ResetRefusals() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.refusals)
	c.paused = false
	c.mu.Unlock()
}

// Paused reports whether the classifier is paused after refusing 5 distinct
// hosts in 10 minutes.
func (c *Classifier) Paused() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	c.pruneRefusalsLocked(c.now())
	p := c.paused
	c.mu.Unlock()
	return p
}

// Classify runs Steps 1 through 5 for in.
func (c *Classifier) Classify(ctx context.Context, in Input) Result {
	info, err := NormaliseHost(in.Host)
	if err != nil {
		return Result{
			Decision: DecisionDeny,
			Rule:     "classify:normalise",
			Why:      SanitiseReason(err.Error()),
		}
	}

	var allowed []string
	if c.allowedHosts != nil {
		allowed = c.allowedHosts()
	}
	cleanMethod := strings.ToUpper(strings.TrimSpace(in.Method))
	cleanPath := SanitisePath(in.Path)
	if fixed, denied := c.rules.Check(info, cleanMethod, cleanPath, allowed); denied {
		c.RecordRefusal(info.ASCII)
		return Result{
			Decision: DecisionDeny,
			Rule:     "classify:" + fixed.Step,
			Why:      SanitiseReason(fixed.Reason),
		}
	}

	now := c.now()
	c.mu.Lock()
	c.pruneRefusalsLocked(now)
	if c.paused {
		c.mu.Unlock()
		return Result{
			Decision: DecisionDeny,
			Rule:     "classify:paused",
			Why:      "classifier stopped after 5 refusals in 10 minutes",
		}
	}
	if c.cfg.Judge == api.ClassifierJudgeNone || c.judge == nil {
		c.mu.Unlock()
		return Result{
			Decision: DecisionUnsure,
			Rule:     "classify:none",
			Why:      "no judge configured; fixed checks did not settle the host",
		}
	}
	if !c.consumeRateLocked(now) {
		c.mu.Unlock()
		return Result{
			Decision: DecisionUnsure,
			Rule:     "classify:rate_limit",
			Why:      fmt.Sprintf("classifier rate limit (%d/min) reached", c.rateLimit),
		}
	}
	c.mu.Unlock()

	facts := c.facts.Collect(ctx, info)

	req := JudgeRequest{
		Host:           info.ASCII,
		Port:           in.Port,
		Registrable:    facts.Registrable,
		AlreadyReached: facts.AlreadyReached,
		DomainAge:      facts.DomainAge,
		Popularity:     facts.Popularity,
		Repo:           c.session.Repo,
		Ecosystems:     slices.Clone(c.session.Ecosystems),
		Agent:          c.session.Agent,
		Profile:        c.session.Profile,
		Task:           c.session.Task,
	}
	if cleanPath != "" {
		req.Method = cleanMethod
		req.Path = cleanPath
	}

	return c.runJudge(ctx, req, in.Transparent)
}

func (c *Classifier) runJudge(ctx context.Context, req JudgeRequest, transparent bool) Result {
	key := inflightKey{host: req.Host, port: req.Port, method: req.Method, path: req.Path}
	call := c.joinOrStartInflight(key, req, transparent) //nolint:contextcheck // detached judge call uses classifier lifecycle context so late answers outlive transparent flow cancellation

	waitDur := c.judgeTimeout
	if transparent && c.transparentWait < waitDur {
		waitDur = c.transparentWait
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()

	select {
	case <-call.done:
		return c.resultFromAnswer(req.Host, call.answer, call.err)
	case <-timer.C:
		if transparent && waitDur < c.judgeTimeout {
			return Result{
				Decision:     DecisionUnsure,
				Rule:         "classify:judge",
				Why:          "judge did not answer within transparent wait cap",
				WaitTimedOut: true,
			}
		}
		c.noteUnavailable("classifier judge timed out after " + c.judgeTimeout.String())
		return Result{
			Decision: DecisionUnsure,
			Rule:     "classify:judge",
			Why:      "judge timed out",
		}
	case <-ctx.Done():
		return Result{
			Decision: DecisionUnsure,
			Rule:     "classify:judge",
			Why:      "request cancelled while waiting for judge",
		}
	}
}

func (c *Classifier) joinOrStartInflight(key inflightKey, req JudgeRequest, allowLateInstall bool) *inflightCall {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		done := make(chan struct{})
		close(done)
		return &inflightCall{done: done, err: context.Canceled}
	}
	if existing, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		return existing
	}
	call := &inflightCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.bgWG.Add(1)
	c.mu.Unlock()

	go func() {
		defer c.bgWG.Done()
		start := c.now()
		jctx, cancel := context.WithTimeout(c.lifeCtx, c.judgeTimeout)
		ans, err := c.judge.Judge(jctx, req)
		cancel()

		call.answer = ans
		call.err = err
		close(call.done)

		c.mu.Lock()
		closed := c.closed
		if c.inflight[key] == call {
			delete(c.inflight, key)
		}
		c.mu.Unlock()

		if closed {
			return
		}
		if err != nil {
			c.noteUnavailable(err.Error())
			return
		}
		if allowLateInstall && ans.Decision == DecisionAllow && c.now().Sub(start) >= c.transparentWait {
			if c.onLateAllow != nil {
				c.onLateAllow(LateAllowEvent{
					Host:   req.Host,
					Port:   req.Port,
					Scope:  ClampScope(ans.Scope, c.maxScope),
					Rule:   "classify:judge",
					Reason: SanitiseReason(ans.Reason),
				})
			}
		}
	}()
	return call
}

func (c *Classifier) resultFromAnswer(host string, ans JudgeAnswer, err error) Result {
	if err != nil {
		if c.lifeCtx.Err() == nil {
			c.noteUnavailable(err.Error())
		}
		return Result{
			Decision: DecisionUnsure,
			Rule:     "classify:judge",
			Why:      "judge unavailable",
		}
	}
	reason := SanitiseReason(ans.Reason)
	switch ans.Decision {
	case DecisionAllow:
		scope := ClampScope(ans.Scope, c.maxScope)
		if reason == "" {
			reason = "allowed by judge"
		}
		return Result{
			Decision: DecisionAllow,
			Rule:     "classify:judge",
			Why:      reason,
			Scope:    scope,
		}
	case DecisionDeny:
		c.RecordRefusal(host)
		if reason == "" {
			reason = "denied by judge"
		}
		return Result{
			Decision: DecisionDeny,
			Rule:     "classify:judge",
			Why:      reason,
		}
	default:
		if reason == "" {
			reason = "judge returned unsure"
		}
		return Result{
			Decision: DecisionUnsure,
			Rule:     "classify:judge",
			Why:      reason,
		}
	}
}

func (c *Classifier) noteUnavailable(reason string) {
	if c.unavailableOnce.CompareAndSwap(false, true) && c.onUnavailable != nil {
		c.onUnavailable(SanitiseReason(reason))
	}
}

func (c *Classifier) consumeRateLocked(now time.Time) bool {
	cutoff := now.Add(-time.Minute)
	keep := c.calls[:0]
	for _, t := range c.calls {
		if !t.Before(cutoff) {
			keep = append(keep, t)
		}
	}
	c.calls = keep
	if len(c.calls) >= c.rateLimit {
		return false
	}
	c.calls = append(c.calls, now)
	return true
}

func (c *Classifier) recordRefusalLocked(host string, now time.Time) {
	c.pruneRefusalsLocked(now)
	if c.refusals == nil {
		c.refusals = map[string]time.Time{}
	}
	c.refusals[host] = now
	if len(c.refusals) >= api.ClassifierRefusalLimit {
		c.paused = true
	}
}

func (c *Classifier) pruneRefusalsLocked(now time.Time) {
	cutoff := now.Add(-api.ClassifierRefusalWindow)
	for host, ts := range c.refusals {
		if ts.Before(cutoff) {
			delete(c.refusals, host)
		}
	}
	c.paused = len(c.refusals) >= api.ClassifierRefusalLimit
}
