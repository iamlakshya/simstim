package classify

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestJudgeRateLimitAndFiveRefusalCircuitBreaker(t *testing.T) {
	t.Parallel()

	var judgeCalls atomic.Int32
	cl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge: api.ClassifierJudgeModel,
			Rate:  2,
		},
		Judge: fakeJudge{fn: func(_ context.Context, _ JudgeRequest) (JudgeAnswer, error) {
			judgeCalls.Add(1)
			return JudgeAnswer{Decision: DecisionAllow, Reason: "ok", Scope: "once"}, nil
		}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer cl.Close()

	for i := range 2 {
		res := cl.Classify(context.Background(), Input{Host: fmt.Sprintf("ok%d.example.com", i), Port: 443})
		if res.Decision != DecisionAllow {
			t.Fatalf("call %d = %+v, want allow", i, res)
		}
	}
	// 3rd call within 1 minute hits rate limit without calling judge.
	res3 := cl.Classify(context.Background(), Input{Host: "ok3.example.com", Port: 443})
	if res3.Decision != DecisionUnsure || res3.Rule != "classify:rate_limit" {
		t.Fatalf("call 3 = %+v, want unsure classify:rate_limit", res3)
	}
	if judgeCalls.Load() != 2 {
		t.Fatalf("judgeCalls = %d, want 2", judgeCalls.Load())
	}

	// Circuit breaker: 20 refused flows to ONE host count as 1 refusal (spec 7.2);
	// 5 distinct refused hosts pause the classifier and refuse the 6th immediately.
	var denyJudgeCalls atomic.Int32
	cl2, err := New(Options{
		Config: api.ClassifierConfig{
			Judge: api.ClassifierJudgeModel,
			Rate:  50,
		},
		Judge: fakeJudge{fn: func(_ context.Context, _ JudgeRequest) (JudgeAnswer, error) {
			denyJudgeCalls.Add(1)
			return JudgeAnswer{Decision: DecisionDeny, Reason: "nope"}, nil
		}},
	})
	if err != nil {
		t.Fatalf("New cl2: %v", err)
	}
	defer cl2.Close()

	// 20 refused flows to the same host count as 1 refusal, not 5.
	for i := range 20 {
		r := cl2.Classify(context.Background(), Input{Host: "repeat.example.com", Port: 443})
		if r.Decision != DecisionDeny {
			t.Fatalf("repeat deny %d = %+v", i, r)
		}
	}
	if cl2.Paused() {
		t.Fatal("20 refusals to one host must count as 1 refusal, not pause classifier")
	}

	// 4 more distinct refused hosts reach the 5-host threshold.
	for i := 1; i < 5; i++ {
		r := cl2.Classify(context.Background(), Input{Host: fmt.Sprintf("bad%d.example.com", i), Port: 443})
		if r.Decision != DecisionDeny {
			t.Fatalf("deny %d = %+v", i, r)
		}
	}
	if !cl2.Paused() {
		t.Fatal("expected classifier to pause after 5 distinct refused hosts")
	}
	callsAtPause := denyJudgeCalls.Load()
	pausedRes := cl2.Classify(context.Background(), Input{Host: "sixth.example.com", Port: 443})
	if pausedRes.Decision != DecisionDeny || pausedRes.Rule != "classify:paused" {
		t.Fatalf("6th distinct host = %+v, want deny classify:paused", pausedRes)
	}
	if denyJudgeCalls.Load() != callsAtPause {
		t.Fatalf("judge called while paused: got %d, want %d", denyJudgeCalls.Load(), callsAtPause)
	}
	// Fixed checks still block with their specific step rule even while paused.
	fixedRes := cl2.Classify(context.Background(), Input{Host: "webhook.site", Port: 443})
	if fixedRes.Decision != DecisionDeny || fixedRes.Rule != "classify:exfil_host" {
		t.Fatalf("fixed check while paused = %+v, want classify:exfil_host deny", fixedRes)
	}
	cl2.ResetRefusals()
	if cl2.Paused() {
		t.Fatal("expected ResetRefusals to unpause classifier")
	}

	// Step 2 fixed denies under judge = "none" also trigger the 5-distinct-host stop.
	clFixed, err := New(Options{
		Config: api.ClassifierConfig{Judge: api.ClassifierJudgeNone, Unsure: api.ClassifierUnsureAsk},
	})
	if err != nil {
		t.Fatalf("New clFixed: %v", err)
	}
	defer clFixed.Close()
	for range 20 {
		r := clFixed.Classify(context.Background(), Input{Host: "webhook.site", Port: 443})
		if r.Decision != DecisionDeny {
			t.Fatalf("fixed deny repeat = %+v", r)
		}
	}
	if clFixed.Paused() {
		t.Fatal("20 fixed denies to webhook.site must count as 1 refusal")
	}
	for _, host := range []string{"requestcatcher.com", "lhr.life", "oast.fun", "1.2.3.4"} {
		r := clFixed.Classify(context.Background(), Input{Host: host, Port: 443})
		if r.Decision != DecisionDeny {
			t.Fatalf("fixed deny %s = %+v", host, r)
		}
	}
	if !clFixed.Paused() {
		t.Fatal("expected 5 distinct fixed-deny hosts under judge=none to pause classifier")
	}
	sixthFixed := clFixed.Classify(context.Background(), Input{Host: "unknown-sixth.example.com", Port: 443})
	if sixthFixed.Decision != DecisionDeny || sixthFixed.Rule != "classify:paused" {
		t.Fatalf("6th unknown host under judge=none paused = %+v, want deny classify:paused", sixthFixed)
	}
}

func TestRefusalCircuitBreakerBoundsTrackedHosts(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	curNow := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}

	cl, err := New(Options{
		Config: api.ClassifierConfig{Judge: api.ClassifierJudgeNone},
		Now:    nowFn,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer cl.Close()

	for i := range 200 {
		res := cl.Classify(context.Background(), Input{
			Host: fmt.Sprintf("sub%d.webhook.site", i),
			Port: 443,
		})
		if res.Decision != DecisionDeny {
			t.Fatalf("sub%d.webhook.site = %+v, want deny", i, res)
		}
	}
	cl.mu.Lock()
	gotTracked := len(cl.refusals)
	cl.mu.Unlock()
	if gotTracked > api.ClassifierRefusalLimit {
		t.Fatalf("tracked refusal hosts = %d, want <= %d", gotTracked, api.ClassifierRefusalLimit)
	}
	if !cl.Paused() {
		t.Fatal("expected classifier to be paused")
	}

	// Advancing past the refusal window clears the pause cleanly.
	mu.Lock()
	curNow = curNow.Add(api.ClassifierRefusalWindow + time.Second)
	mu.Unlock()
	if cl.Paused() {
		t.Fatal("expected classifier to unpause after refusal window elapsed")
	}
}
