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
	done                chan struct{}
	deadline            time.Time
	answer              JudgeAnswer
	err                 error
	finished            bool // guarded by Classifier.mu
	timedOutTransparent bool // guarded by Classifier.mu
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

	bgWG sync.WaitGroup

	unavailableOnce atomic.Bool

	mu           sync.Mutex
	closed       bool
	calls        []time.Time
	refusals     map[string]time.Time // normalised host -> latest refusal time within window
	paused       bool
	inflight     map[inflightKey]*inflightCall
	nextCancelID int
	cancels      map[int]context.CancelFunc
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
		refusals:        map[string]time.Time{},
		inflight:        map[inflightKey]*inflightCall{},
		cancels:         map[int]context.CancelFunc{},
	}, nil
}

// Close cancels any in-flight background judge calls, waits for them to end,
// and closes idle connections held by the classifier's judge and RDAP clients.
func (c *Classifier) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.closed = true
	for _, cancel := range c.cancels {
		cancel()
	}
	clear(c.cancels)
	c.mu.Unlock()
	c.bgWG.Wait()
	if c.facts != nil {
		c.facts.Close()
	}
	if closer, ok := c.judge.(interface{ Close() }); ok {
		closer.Close()
	}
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

// TransparentWait returns the configured per-flow transparent wait ceiling.
func (c *Classifier) TransparentWait() time.Duration {
	if c == nil || c.transparentWait <= 0 {
		return api.MaxClassifierTransparentWait
	}
	return c.transparentWait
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

	reqMethod := ""
	if cleanPath != "" {
		reqMethod = cleanMethod
	}
	key := inflightKey{host: info.ASCII, port: in.Port, method: reqMethod, path: cleanPath}
	transDeadline := in.Deadline
	if in.Transparent && transDeadline.IsZero() {
		transDeadline = time.Now().Add(c.transparentWait)
	}

	now := c.now()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return Result{
			Decision: DecisionUnsure,
			Rule:     "classify:judge",
			Why:      "classifier closed",
		}
	}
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
	if existing, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		return c.waitForInflight(ctx, existing, in.Transparent, transDeadline)
	}
	if !c.consumeRateLocked(now) {
		c.mu.Unlock()
		return Result{
			Decision: DecisionUnsure,
			Rule:     "classify:rate_limit",
			Why:      fmt.Sprintf("classifier rate limit (%d/min) reached", c.rateLimit),
		}
	}
	call := &inflightCall{
		done:     make(chan struct{}),
		deadline: time.Now().Add(c.judgeTimeout),
	}
	callCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), call.deadline)
	cancelID := c.nextCancelID
	c.nextCancelID++
	c.cancels[cancelID] = cancel
	c.inflight[key] = call
	c.bgWG.Add(1)
	c.mu.Unlock()

	c.startInflight(callCtx, cancelID, cancel, call, key, info, in.Port, reqMethod, cleanPath)
	return c.waitForInflight(ctx, call, in.Transparent, transDeadline)
}

func (c *Classifier) startInflight(callCtx context.Context, cancelID int, cancel context.CancelFunc, call *inflightCall, key inflightKey, info HostInfo, port int, method, path string) {
	go func() {
		defer func() {
			cancel()
			c.mu.Lock()
			delete(c.cancels, cancelID)
			c.mu.Unlock()
			c.bgWG.Done()
		}()
		facts := c.facts.Collect(callCtx, info)
		req := JudgeRequest{
			Host:           info.ASCII,
			Port:           port,
			Registrable:    facts.Registrable,
			AlreadyReached: facts.AlreadyReached,
			DomainAge:      facts.DomainAge,
			Popularity:     facts.Popularity,
			Method:         method,
			Path:           path,
			Repo:           c.session.Repo,
			Ecosystems:     slices.Clone(c.session.Ecosystems),
			Agent:          c.session.Agent,
			Profile:        c.session.Profile,
			Task:           c.session.Task,
		}
		var (
			ans JudgeAnswer
			err error
		)
		if err = callCtx.Err(); err == nil {
			ans, err = c.judge.Judge(callCtx, req)
		}

		c.mu.Lock()
		call.answer = ans
		call.err = err
		call.finished = true
		closed := c.closed
		if c.inflight[key] == call {
			delete(c.inflight, key)
		}
		if !closed && err == nil && ans.Decision == DecisionDeny {
			c.recordRefusalLocked(info.ASCII, c.now())
		}
		fireLate := !closed && err == nil && ans.Decision == DecisionAllow && call.timedOutTransparent
		close(call.done)
		c.mu.Unlock()

		if closed {
			return
		}
		if err != nil {
			c.noteUnavailable(err.Error())
			return
		}
		if fireLate && c.onLateAllow != nil {
			c.onLateAllow(LateAllowEvent{
				Host:   req.Host,
				Port:   req.Port,
				Scope:  ClampScope(ans.Scope, c.maxScope),
				Rule:   "classify:judge",
				Reason: SanitiseReason(ans.Reason),
			})
		}
	}()
}

func (c *Classifier) waitForInflight(ctx context.Context, call *inflightCall, transparent bool, transDeadline time.Time) Result {
	select {
	case <-call.done:
		return c.resultFromAnswer(call.answer, call.err)
	default:
	}
	waitDur := max(time.Until(call.deadline), 0)
	transparentCap := false
	if transparent {
		rem := time.Until(transDeadline)
		if rem <= 0 {
			c.mu.Lock()
			if call.finished {
				ans, err := call.answer, call.err
				c.mu.Unlock()
				return c.resultFromAnswer(ans, err)
			}
			call.timedOutTransparent = true
			c.mu.Unlock()
			return Result{
				Decision:     DecisionUnsure,
				Rule:         "classify:judge",
				Why:          "judge did not answer within transparent wait cap",
				WaitTimedOut: true,
			}
		}
		if rem < waitDur {
			waitDur = rem
			transparentCap = true
		}
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()

	select {
	case <-call.done:
		return c.resultFromAnswer(call.answer, call.err)
	case <-timer.C:
		if transparentCap {
			c.mu.Lock()
			if call.finished {
				ans, err := call.answer, call.err
				c.mu.Unlock()
				return c.resultFromAnswer(ans, err)
			}
			call.timedOutTransparent = true
			c.mu.Unlock()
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

func (c *Classifier) resultFromAnswer(ans JudgeAnswer, err error) Result {
	if err != nil {
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if !closed {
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
