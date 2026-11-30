package egress

import (
	"context"
	"sync"
	"testing"
	"time"
)

type manualTimer struct {
	d       time.Duration
	fn      func()
	stopped bool
	fired   bool
}

type manualHoldClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*manualTimer
}

func newManualHoldClock() *manualHoldClock {
	return &manualHoldClock{now: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
}

func (c *manualHoldClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *manualHoldClock) AfterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	mt := &manualTimer{d: d, fn: f}
	c.timers = append(c.timers, mt)
	c.mu.Unlock()
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		if mt.stopped || mt.fired {
			return false
		}
		mt.stopped = true
		return true
	}
}

func (c *manualHoldClock) waitForDuration(t *testing.T, want time.Duration) *manualTimer {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		for _, mt := range c.timers {
			if mt.d == want && !mt.stopped && !mt.fired {
				c.mu.Unlock()
				return mt
			}
		}
		c.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for timer of duration %v", want)
	return nil
}

func (c *manualHoldClock) fire(mt *manualTimer) {
	c.mu.Lock()
	if mt.stopped || mt.fired {
		c.mu.Unlock()
		return
	}
	mt.fired = true
	fn := mt.fn
	c.mu.Unlock()
	fn()
}

// Regression test for R1-7a-codex #4: AnswerOnce racing with a waiter's hold
// timeout must never drop the one-shot approval. Either the waiting flow
// receives HoldAllowedOnce, or (if the waiter detached first) AnswerOnce
// installs a 1-use --once rule so the follow-up flow passes.
func TestHoldAnswerOnceNeverLosesApprovalOnTimeoutRace(t *testing.T) {
	const iters = 300
	for i := range iters {
		eng, err := NewEngine(Config{
			Session: "devbox/once-race",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Unknown: UnknownAsk, Hold: "1s", AskOpen: "5m"},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		clk := newManualHoldClock()
		hm := NewHoldManager(eng, HoldOptions{Clock: clk})

		resCh := make(chan HoldResult, 1)
		go func() {
			resCh <- hm.Wait(context.Background(), "race.example", 443, false)
		}()

		held := waitForSingleHold(t, hm)
		waitForWaiters(t, hm, held[0].ID, 1)
		waitTimer := clk.waitForDuration(t, time.Second)

		start := make(chan struct{})
		ansCh := make(chan error, 1)
		go func() {
			<-start
			clk.fire(waitTimer)
		}()
		go func() {
			<-start
			ansCh <- hm.AnswerOnce(held[0].ID)
		}()
		close(start)

		ansErr := <-ansCh
		res := <-resCh
		hm.Close()

		if ansErr != nil {
			t.Fatalf("iter %d: AnswerOnce error = %v", i, ansErr)
		}
		if res.Outcome == HoldAllowedOnce {
			continue
		}
		if res.Outcome != HoldTimedOut {
			t.Fatalf("iter %d: unexpected Wait outcome = %+v", i, res)
		}
		dec := eng.DecideForFlow(Request{Host: "race.example", Port: 443})
		if dec.Action != ActionAllow {
			t.Fatalf("iter %d: once approval lost: Wait=%+v, follow-up DecideForFlow=%+v", i, res, dec)
		}
	}
}
