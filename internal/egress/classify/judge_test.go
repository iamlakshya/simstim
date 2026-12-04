package classify

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

type fakeJudge struct {
	fn func(context.Context, JudgeRequest) (JudgeAnswer, error)
}

func (f fakeJudge) Judge(ctx context.Context, req JudgeRequest) (JudgeAnswer, error) {
	return f.fn(ctx, req)
}

type trackingCloseIdleTransport struct {
	base   http.RoundTripper
	closed atomic.Int32
}

func (tr *trackingCloseIdleTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return tr.base.RoundTrip(r)
}

func (tr *trackingCloseIdleTransport) CloseIdleConnections() {
	tr.closed.Add(1)
}

func TestJudgeScopeClamping(t *testing.T) {
	t.Parallel()

	cases := []struct {
		req, max, want string
	}{
		{"once", "once", "once"},
		{"session", "once", "once"},
		{"repo", "once", "once"},
		{"all", "once", "once"},
		{"", "once", "once"},
		{"once", "session", "once"},
		{"session", "session", "session"},
		{"repo", "session", "once"},
		{"all", "session", "once"},
		{"session", "all", "once"},
	}
	for _, tc := range cases {
		if got := ClampScope(tc.req, tc.max); got != tc.want {
			t.Errorf("ClampScope(%q, %q) = %q, want %q", tc.req, tc.max, got, tc.want)
		}
	}
}

func TestJudgeTimeoutAndUnavailableOnce(t *testing.T) {
	t.Parallel()

	var unavailCount atomic.Int32
	cl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge:   api.ClassifierJudgeModel,
			Timeout: "80ms",
		},
		Judge: fakeJudge{fn: func(ctx context.Context, _ JudgeRequest) (JudgeAnswer, error) {
			select {
			case <-time.After(500 * time.Millisecond):
				return JudgeAnswer{Decision: DecisionAllow}, nil
			case <-ctx.Done():
				return JudgeAnswer{}, ctx.Err()
			}
		}},
		OnUnavailable: func(string) {
			unavailCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer cl.Close()

	for i := range 3 {
		res := cl.Classify(context.Background(), Input{
			Host: fmt.Sprintf("slow%d.example.com", i),
			Port: 443,
		})
		if res.Decision != DecisionUnsure {
			t.Fatalf("call %d decision = %q, want unsure", i, res.Decision)
		}
	}
	if got := unavailCount.Load(); got != 1 {
		t.Fatalf("OnUnavailable called %d times, want exactly 1", got)
	}
}

func TestTransparentCapAndLateAnswerInstall(t *testing.T) {
	t.Parallel()

	lateCh := make(chan LateAllowEvent, 1)
	cl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge:    api.ClassifierJudgeModel,
			Timeout:  "500ms",
			MaxScope: api.ClassifierScopeOnce,
		},
		TransparentWait: 60 * time.Millisecond,
		Judge: fakeJudge{fn: func(ctx context.Context, _ JudgeRequest) (JudgeAnswer, error) {
			select {
			case <-time.After(160 * time.Millisecond):
				return JudgeAnswer{Decision: DecisionAllow, Reason: "late ok", Scope: "session"}, nil
			case <-ctx.Done():
				return JudgeAnswer{}, ctx.Err()
			}
		}},
		OnLateAllow: func(ev LateAllowEvent) {
			lateCh <- ev
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer cl.Close()

	start := time.Now()
	res := cl.Classify(context.Background(), Input{
		Host:        "late.example.com",
		Port:        443,
		Transparent: true,
	})
	elapsed := time.Since(start)
	if res.Decision != DecisionUnsure || !res.WaitTimedOut {
		t.Fatalf("transparent fast-return result = %+v, want unsure + WaitTimedOut", res)
	}
	if elapsed > 140*time.Millisecond {
		t.Fatalf("transparent wait took %v, exceeded cap", elapsed)
	}

	select {
	case ev := <-lateCh:
		if ev.Host != "late.example.com" || ev.Port != 443 || ev.Scope != api.ClassifierScopeOnce {
			t.Fatalf("unexpected late allow event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OnLateAllow after transparent cap")
	}
}

func TestClassifierCloseConcurrentWithClassify(t *testing.T) {
	t.Parallel()

	rdapOff := false
	for iter := range 25 {
		var closed atomic.Bool
		var lateAfterClose atomic.Int32
		cl, err := New(Options{
			Config: api.ClassifierConfig{
				Judge:    api.ClassifierJudgeModel,
				Endpoint: "http://127.0.0.1:11434/v1",
				Model:    "test-model",
				Rate:     200,
				RDAP:     &rdapOff,
			},
			TransparentWait: time.Millisecond,
			Judge: fakeJudge{fn: func(ctx context.Context, _ JudgeRequest) (JudgeAnswer, error) {
				select {
				case <-time.After(2 * time.Millisecond):
					return JudgeAnswer{Decision: DecisionAllow, Scope: "once", Reason: "ok"}, nil
				case <-ctx.Done():
					return JudgeAnswer{}, ctx.Err()
				}
			}},
			OnLateAllow: func(LateAllowEvent) {
				if closed.Load() {
					lateAfterClose.Add(1)
				}
			},
		})
		if err != nil {
			t.Fatalf("New iter %d: %v", iter, err)
		}

		var wg sync.WaitGroup
		for g := range 8 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for k := range 4 {
					_ = cl.Classify(context.Background(), Input{
						Host:        fmt.Sprintf("h-%d-%d.example.com", id, k),
						Port:        443,
						Transparent: true,
					})
				}
			}(g)
		}

		time.Sleep(time.Millisecond)
		cl.Close()
		closed.Store(true)
		wg.Wait()

		if n := lateAfterClose.Load(); n != 0 {
			t.Fatalf("iter %d: %d late-allow callbacks fired after Close()", iter, n)
		}
	}
}

func TestCoalescedTransparentJoinReceivesLateAllow(t *testing.T) {
	t.Parallel()

	judgeStarted := make(chan struct{})
	releaseJudge := make(chan struct{})
	lateCh := make(chan LateAllowEvent, 2)

	cl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge:    api.ClassifierJudgeModel,
			Timeout:  "2s",
			MaxScope: api.ClassifierScopeOnce,
		},
		TransparentWait: 40 * time.Millisecond,
		Judge: fakeJudge{fn: func(ctx context.Context, _ JudgeRequest) (JudgeAnswer, error) {
			close(judgeStarted)
			select {
			case <-releaseJudge:
				return JudgeAnswer{Decision: DecisionAllow, Reason: "coalesced allow", Scope: "session"}, nil
			case <-ctx.Done():
				return JudgeAnswer{}, ctx.Err()
			}
		}},
		OnLateAllow: func(ev LateAllowEvent) {
			lateCh <- ev
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer cl.Close()

	explicitDone := make(chan Result, 1)
	go func() {
		explicitDone <- cl.Classify(context.Background(), Input{
			Host:        "coalesce.example.com",
			Port:        443,
			Transparent: false,
		})
	}()

	<-judgeStarted
	transRes := cl.Classify(context.Background(), Input{
		Host:        "coalesce.example.com",
		Port:        443,
		Transparent: true,
	})
	if transRes.Decision != DecisionUnsure || !transRes.WaitTimedOut {
		t.Fatalf("transparent coalesced result = %+v, want unsure + WaitTimedOut", transRes)
	}

	close(releaseJudge)
	expRes := <-explicitDone
	if expRes.Decision != DecisionAllow {
		t.Fatalf("explicit result = %+v, want allow", expRes)
	}

	select {
	case ev := <-lateCh:
		if ev.Host != "coalesce.example.com" || ev.Port != 443 || ev.Scope != api.ClassifierScopeOnce {
			t.Fatalf("unexpected late allow event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("OnLateAllow did not fire for transparent waiter coalesced onto explicit call")
	}
}

func TestTransparentDirectAllowDoesNotDoubleFireLateAllow(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	curNow := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}
	var lateCount atomic.Int32
	cl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge:    api.ClassifierJudgeModel,
			Timeout:  "2s",
			MaxScope: api.ClassifierScopeOnce,
		},
		TransparentWait: 500 * time.Millisecond,
		Now:             nowFn,
		Judge: fakeJudge{fn: func(_ context.Context, _ JudgeRequest) (JudgeAnswer, error) {
			// Advance logical clock past TransparentWait while finishing well before the real timer.
			mu.Lock()
			curNow = curNow.Add(600 * time.Millisecond)
			mu.Unlock()
			return JudgeAnswer{Decision: DecisionAllow, Reason: "fast enough", Scope: "once"}, nil
		}},
		OnLateAllow: func(LateAllowEvent) {
			lateCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	res := cl.Classify(context.Background(), Input{
		Host:        "boundary.example.com",
		Port:        443,
		Transparent: true,
	})
	cl.Close()

	if res.Decision != DecisionAllow || res.WaitTimedOut {
		t.Fatalf("result = %+v, want direct DecisionAllow without WaitTimedOut", res)
	}
	if got := lateCount.Load(); got != 0 {
		t.Fatalf("OnLateAllow fired %d times after direct allow, want 0", got)
	}
}

func TestClassifierCloseClosesJudgeAndRDAPTransports(t *testing.T) {
	t.Parallel()

	// Default ModelJudge and FactsCollector transports must set IdleConnTimeout > 0.
	defaultMJ, err := NewModelJudge(ModelJudgeOptions{
		Endpoint: "https://api.openai.com/v1",
		Model:    "gpt-test",
	})
	if err != nil {
		t.Fatalf("NewModelJudge: %v", err)
	}
	if tr, ok := defaultMJ.client.Transport.(*http.Transport); !ok || tr.IdleConnTimeout <= 0 {
		t.Fatalf("default ModelJudge transport IdleConnTimeout = %v, want > 0", tr)
	}
	defaultFC, err := NewFactsCollector(FactsOptions{RDAPEnabled: true})
	if err != nil {
		t.Fatalf("NewFactsCollector: %v", err)
	}
	if tr, ok := defaultFC.rdapClient.Transport.(*http.Transport); !ok || tr.IdleConnTimeout <= 0 {
		t.Fatalf("default FactsCollector RDAP transport IdleConnTimeout = %v, want > 0", tr)
	}

	judgeTr := &trackingCloseIdleTransport{base: http.DefaultTransport}
	rdapTr := &trackingCloseIdleTransport{base: http.DefaultTransport}
	mj, err := NewModelJudge(ModelJudgeOptions{
		Endpoint:   "http://127.0.0.1:11434/v1",
		Model:      "test-model",
		HTTPClient: &http.Client{Transport: judgeTr},
	})
	if err != nil {
		t.Fatalf("NewModelJudge custom: %v", err)
	}
	rdapOn := true
	cl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge:    api.ClassifierJudgeModel,
			Endpoint: "http://127.0.0.1:11434/v1",
			Model:    "test-model",
			RDAP:     &rdapOn,
		},
		Judge:      mj,
		RDAPClient: &http.Client{Transport: rdapTr},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cl.Close()
	if judgeTr.closed.Load() < 1 {
		t.Fatalf("judge transport CloseIdleConnections calls = %d, want >= 1", judgeTr.closed.Load())
	}
	if rdapTr.closed.Load() < 1 {
		t.Fatalf("RDAP transport CloseIdleConnections calls = %d, want >= 1", rdapTr.closed.Load())
	}
}

// Regression test for T0656 #11: coalesced concurrent Classify calls consume a
// single rate-limit token and a single RDAP lookup, and detached DecisionDeny
// completions still record a refusal toward the 5-in-10m circuit breaker.
func TestClassifierCoalescingRateLimitAndDetachedDenyRefusal(t *testing.T) {
	t.Parallel()

	t.Run("coalesced callers consume one rate token", func(t *testing.T) {
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		var judgeCalls atomic.Int32

		cl, err := New(Options{
			Config: api.ClassifierConfig{
				Judge:    api.ClassifierJudgeModel,
				Timeout:  "2s",
				Rate:     1,
				MaxScope: api.ClassifierScopeOnce,
			},
			Judge: fakeJudge{fn: func(_ context.Context, _ JudgeRequest) (JudgeAnswer, error) {
				judgeCalls.Add(1)
				select {
				case started <- struct{}{}:
				default:
				}
				<-release
				return JudgeAnswer{Decision: DecisionAllow, Reason: "coalesced ok", Scope: "once"}, nil
			}},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer cl.Close()

		const waiters = 4
		results := make(chan Result, waiters)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- cl.Classify(context.Background(), Input{Host: "shared.example.org", Port: 443})
		}()
		<-started

		for range waiters - 1 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results <- cl.Classify(context.Background(), Input{Host: "shared.example.org", Port: 443})
			}()
		}
		time.Sleep(30 * time.Millisecond)
		close(release)
		wg.Wait()
		close(results)

		for res := range results {
			if res.Decision != DecisionAllow {
				t.Fatalf("coalesced result = %+v, want DecisionAllow (must not hit rate_limit)", res)
			}
		}
		if got := judgeCalls.Load(); got != 1 {
			t.Fatalf("judge calls = %d, want 1", got)
		}
	})

	t.Run("detached judge deny records refusal after waiter leaves", func(t *testing.T) {
		release := make(chan struct{})
		cl, err := New(Options{
			Config: api.ClassifierConfig{
				Judge:   api.ClassifierJudgeModel,
				Timeout: "2s",
				Rate:    30,
			},
			TransparentWait: 25 * time.Millisecond,
			Judge: fakeJudge{fn: func(_ context.Context, _ JudgeRequest) (JudgeAnswer, error) {
				<-release
				return JudgeAnswer{Decision: DecisionDeny, Reason: "suspicious"}, nil
			}},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer cl.Close()

		// Seed 4 prior distinct host refusals; the 5th comes from a detached deny.
		for _, h := range []string{"d1.example", "d2.example", "d3.example", "d4.example"} {
			cl.RecordRefusal(h)
		}
		if cl.Paused() {
			t.Fatal("classifier paused prematurely after 4 refusals")
		}

		res := cl.Classify(context.Background(), Input{
			Host:        "detached-deny.example",
			Port:        443,
			Transparent: true,
		})
		if !res.WaitTimedOut {
			t.Fatalf("expected WaitTimedOut before judge released, got %+v", res)
		}
		close(release)

		deadline := time.Now().Add(2 * time.Second)
		for !cl.Paused() {
			if time.Now().After(deadline) {
				t.Fatal("detached judge DecisionDeny did not record 5th refusal to pause classifier")
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClassifierSharesSingleJudgeTimeoutAcrossFactsAndJudge(t *testing.T) {
	t.Run("judge inherits remaining budget after RDAP", func(t *testing.T) {
		rdapDelay := 120 * time.Millisecond
		budget := 220 * time.Millisecond

		facts, err := NewFactsCollector(FactsOptions{
			RDAPEnabled: true,
			RDAPClient: &http.Client{
				Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
					select {
					case <-time.After(rdapDelay):
						return &http.Response{
							StatusCode: http.StatusNotFound,
							Body:       http.NoBody,
							Header:     make(http.Header),
						}, nil
					case <-r.Context().Done():
						return nil, r.Context().Err()
					}
				}),
			},
		})
		if err != nil {
			t.Fatalf("NewFactsCollector: %v", err)
		}

		judgeDone := make(chan time.Duration, 1)
		judgeRem := make(chan time.Duration, 1)
		start := time.Now()
		cl, err := New(Options{
			Config: api.ClassifierConfig{
				Judge:    api.ClassifierJudgeCommand,
				Command:  "true",
				MaxScope: api.ClassifierScopeOnce,
				Unsure:   api.ClassifierUnsureDeny,
			},
			Facts: facts,
			Judge: fakeJudge{fn: func(ctx context.Context, _ JudgeRequest) (JudgeAnswer, error) {
				if dl, ok := ctx.Deadline(); ok {
					judgeRem <- time.Until(dl)
				} else {
					judgeRem <- -1
				}
				<-ctx.Done()
				judgeDone <- time.Since(start)
				return JudgeAnswer{}, ctx.Err()
			}},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer cl.Close()
		cl.judgeTimeout = budget

		res := cl.Classify(context.Background(), Input{Host: "shared-budget.example", Port: 443})
		if res.Decision != DecisionUnsure {
			t.Fatalf("Classify = %+v, want DecisionUnsure", res)
		}

		select {
		case rem := <-judgeRem:
			// Remaining deadline at judge entry must reflect RDAP elapsed time
			// (~100ms left, definitely below budget - rdapDelay/2 = 160ms).
			if rem <= 0 || rem > budget-rdapDelay/2 {
				t.Fatalf("judge ctx remaining deadline = %v after %v RDAP (budget %v), want shared budget <= %v",
					rem, rdapDelay, budget, budget-rdapDelay/2)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("judge was not called")
		}
		select {
		case total := <-judgeDone:
			// Background goroutine must terminate around budget (~220ms), not rdapDelay+budget (~340ms).
			if total > budget+80*time.Millisecond {
				t.Fatalf("background judge ran for %v (budget %v + RDAP %v)", total, budget, rdapDelay)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("background judge did not exit on shared timeout")
		}
	})

	t.Run("RDAP exceeding judgeTimeout cancels facts and skips judge", func(t *testing.T) {
		budget := 100 * time.Millisecond
		rdapCanceled := make(chan struct{})
		var judgeCalls atomic.Int32

		facts, err := NewFactsCollector(FactsOptions{
			RDAPEnabled: true,
			RDAPClient: &http.Client{
				Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
					<-r.Context().Done()
					close(rdapCanceled)
					return nil, r.Context().Err()
				}),
			},
		})
		if err != nil {
			t.Fatalf("NewFactsCollector: %v", err)
		}

		cl, err := New(Options{
			Config: api.ClassifierConfig{
				Judge:    api.ClassifierJudgeCommand,
				Command:  "true",
				MaxScope: api.ClassifierScopeOnce,
				Unsure:   api.ClassifierUnsureDeny,
			},
			Facts: facts,
			Judge: fakeJudge{fn: func(_ context.Context, _ JudgeRequest) (JudgeAnswer, error) {
				judgeCalls.Add(1)
				return JudgeAnswer{Decision: DecisionAllow}, nil
			}},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer cl.Close()
		cl.judgeTimeout = budget

		res := cl.Classify(context.Background(), Input{Host: "slow-rdap.example", Port: 443})
		if res.Decision != DecisionUnsure {
			t.Fatalf("Classify = %+v, want DecisionUnsure", res)
		}
		select {
		case <-rdapCanceled:
		case <-time.After(1 * time.Second):
			t.Fatal("RDAP request was not cancelled when shared judgeTimeout expired")
		}
		if got := judgeCalls.Load(); got != 0 {
			t.Fatalf("judge was invoked %d times after budget expired during RDAP, want 0", got)
		}
	})
}
