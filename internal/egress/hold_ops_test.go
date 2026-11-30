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

// Regression test for R1-7a-codex #5: a stalled OnChange sink (for example
// backpressure on the ctl link stream) must not delay Wait's context
// cancellation or per-flow hold timeout.
func TestHoldWaitNotBlockedByStalledOnChangeSink(t *testing.T) {
	t.Run("ctx cancellation", func(t *testing.T) {
		eng, err := NewEngine(Config{
			Session: "devbox/stall-cancel",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Unknown: UnknownAsk, Hold: "1s", AskOpen: "5m"},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		block := make(chan struct{})
		hm := NewHoldManager(eng, HoldOptions{
			OnChange: func(HoldStateEvent) { <-block },
		})
		defer func() {
			close(block)
			hm.Close()
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		done := make(chan HoldResult, 1)
		go func() {
			done <- hm.Wait(ctx, "blocked-cancel.example", 443, true)
		}()
		select {
		case res := <-done:
			if res.Outcome != HoldClientGone {
				t.Fatalf("Wait outcome = %+v, want HoldClientGone", res)
			}
		case <-time.After(300 * time.Millisecond):
			t.Fatal("Wait stayed blocked on stalled OnChange past 30ms ctx deadline")
		}
	})

	t.Run("hold timeout", func(t *testing.T) {
		eng, err := NewEngine(Config{
			Session: "devbox/stall-timeout",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Unknown: UnknownAsk, Hold: "1s", AskOpen: "5m"},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		setTestHoldTimeout(eng, 50*time.Millisecond)
		block := make(chan struct{})
		hm := NewHoldManager(eng, HoldOptions{
			OnChange: func(HoldStateEvent) { <-block },
		})
		defer func() {
			close(block)
			hm.Close()
		}()

		done := make(chan HoldResult, 1)
		go func() {
			done <- hm.Wait(context.Background(), "blocked-timeout.example", 443, true)
		}()
		select {
		case res := <-done:
			if res.Outcome != HoldTimedOut {
				t.Fatalf("Wait outcome = %+v, want HoldTimedOut", res)
			}
		case <-time.After(350 * time.Millisecond):
			t.Fatal("Wait stayed blocked on stalled OnChange past 50ms hold timeout")
		}
	})
}

// Regression test for T0470 #13: emitQueue stays bounded under sink
// backpressure, preserves monotonic revision order, and clears its backing
// array once drained.
func TestHoldEmitQueueBoundedAndReleasesSnapshots(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "devbox/emit-bound",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownAsk, Hold: "5s", AskOpen: "5m"},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var (
		mu   sync.Mutex
		revs []uint64
	)
	hm := NewHoldManager(eng, HoldOptions{
		OnChange: func(ev HoldStateEvent) {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
			mu.Lock()
			revs = append(revs, ev.Revision)
			mu.Unlock()
		},
	})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
		hm.Close()
	}()

	// Trigger one event so emitLoop enters OnChange and pauses on release.
	hm.OpenWithoutWaiting("seed.example", 443)
	<-entered

	// Enqueue well over maxHoldEmitQueue events while the sink is stalled.
	total := maxHoldEmitQueue + 80
	hm.mu.Lock()
	for range total {
		hm.revision++
		hm.enqueueEmitLocked(hm.stateEventLocked(false, nil))
	}
	wantLastRev := hm.revision
	qLen := len(hm.emitQueue)
	hm.mu.Unlock()

	if qLen > maxHoldEmitQueue {
		t.Fatalf("emitQueue grew to %d, want <= %d", qLen, maxHoldEmitQueue)
	}

	close(release)
	hm.waitEmitted(wantLastRev, 3*time.Second)

	hm.mu.Lock()
	afterLen := len(hm.emitQueue)
	afterCap := cap(hm.emitQueue)
	hm.mu.Unlock()
	if afterLen != 0 || afterCap != 0 {
		t.Fatalf("drained emitQueue len=%d cap=%d, want 0/0", afterLen, afterCap)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(revs) == 0 || revs[len(revs)-1] != wantLastRev {
		t.Fatalf("emitted revisions = %v, want last %d", revs, wantLastRev)
	}
	for i := 1; i < len(revs); i++ {
		if revs[i] <= revs[i-1] {
			t.Fatalf("revisions out of monotonic order: %v", revs)
		}
	}
}

// Regression test for T0470 #3: a mid-loop AllowOnce error (such as a lock
// installed by a concurrent Engine.Reload while AllowOnceTarget runs) must not
// strand earlier matching holds' waiters, silently drop refusals, or omit a
// HoldStateEvent when earlier state changed.
func TestHoldAllowOnceTargetMidLoopErrorDoesNotStrandWaiters(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "devbox/allow-once-err",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownAsk, Hold: "5s", AskOpen: "5m"},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	hm := NewHoldManager(eng, HoldOptions{})
	defer hm.Close()

	// Seed 1 refusal so we can verify an error return does not silently wipe refusals.
	refRes := hm.OpenWithoutWaiting("refuse-me.example", 443)
	if err := hm.Refuse(refRes.HoldID); err != nil {
		t.Fatalf("Refuse: %v", err)
	}

	// Hold 1 (with waiter) is opened BEFORE Hold 2 (zero waiters) so m.order
	// visits Hold 1 first and Hold 2 second.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	waitDone := make(chan HoldResult, 1)
	go func() {
		waitDone <- hm.Wait(ctx, "a.example.com", 443, false)
	}()
	h1 := waitForSingleHold(t, hm)[0]
	waitForWaiters(t, hm, h1.ID, 1)

	h2Res := hm.OpenWithoutWaiting("b.example.com", 443)
	if h2Res.Outcome != HoldTimedOut || h2Res.HoldID == "" {
		t.Fatalf("OpenWithoutWaiting(b.example.com) = %+v", h2Res)
	}

	// Hold eng.mu while AllowOnceTarget runs so Decide (lock-free atomic load)
	// passes for both holds, then AllowOnceTarget blocks on eng.mu inside
	// Engine.AllowOnce("b.example.com:443", 1) — mirroring a concurrent Reload
	// adding a lock on b.example.com right between Decide and AllowOnce.
	lockedCfg := Config{
		Session: "devbox/allow-once-err",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownAsk, Hold: "5s", AskOpen: "5m"},
		Lock:    LockConfig{Deny: []string{"b.example.com"}},
	}
	lockedSnap, err := compileSnapshot(lockedCfg, nil)
	if err != nil {
		t.Fatalf("compileSnapshot: %v", err)
	}

	eng.mu.Lock()
	errCh := make(chan error, 1)
	go func() {
		errCh <- hm.AllowOnceTarget("*.example.com", 1)
	}()
	// Wait briefly for AllowOnceTarget to acquire hm.mu and block on eng.mu.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !hm.mu.TryLock() {
			break
		}
		hm.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	// Give AllowOnceTarget a moment to reach eng.mu.Lock() inside AllowOnce.
	time.Sleep(15 * time.Millisecond)
	eng.snap.Store(lockedSnap)
	eng.mu.Unlock()

	if err := <-errCh; err == nil {
		t.Fatal("expected AllowOnceTarget to return ErrPolicyLocked for locked b.example.com")
	}
	if got := hm.Snapshot().Refusals; got != 1 {
		t.Fatalf("Refusals after failed AllowOnceTarget = %d, want 1 (must not silently clear on error)", got)
	}

	// Hold 1's waiter must NOT be stranded: either it already received an answer
	// or Hold 1 is still open in hm so AnswerOnce(h1.ID) releases it immediately.
	select {
	case res := <-waitDone:
		if res.Outcome != HoldAllowedOnce {
			t.Fatalf("Hold 1 waiter ended with %+v, want HoldAllowedOnce or still open", res)
		}
	default:
		if err := hm.AnswerOnce(h1.ID); err != nil {
			t.Fatalf("Hold 1 waiter was stranded (detached from hm.byID without waking): AnswerOnce(%s) = %v", h1.ID, err)
		}
		select {
		case res := <-waitDone:
			if res.Outcome != HoldAllowedOnce {
				t.Fatalf("Hold 1 waiter after AnswerOnce = %+v, want HoldAllowedOnce", res)
			}
		case <-time.After(time.Second):
			t.Fatal("Hold 1 waiter never woke even after AnswerOnce")
		}
	}
}

// Regression test for T0470 #13: per-hold waiters are capped at MaxWaiters so
// a burst of flows to one held host cannot grow h.waiters without bound.
func TestHoldWaitCapsWaitersPerHold(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "devbox/waiter-cap",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownAsk, Hold: "5s", AskOpen: "5m"},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	hm := NewHoldManager(eng, HoldOptions{MaxWaiters: 2})
	defer hm.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	results := make(chan HoldResult, 2)
	for range 2 {
		go func() {
			results <- hm.Wait(ctx, "burst-cap.example", 443, false)
		}()
	}
	h := waitForSingleHold(t, hm)[0]
	waitForWaiters(t, hm, h.ID, 2)

	// Third concurrent flow on the same hold hits the per-hold waiter cap immediately.
	res3 := hm.Wait(ctx, "burst-cap.example", 443, false)
	if res3.Outcome != HoldLimit || res3.Rule != "unknown:ask_waiter_limit" || res3.HoldID != h.ID {
		t.Fatalf("3rd Wait = %+v, want HoldLimit/unknown:ask_waiter_limit for %s", res3, h.ID)
	}

	if err := hm.AnswerOnce(h.ID); err != nil {
		t.Fatalf("AnswerOnce: %v", err)
	}
	for range 2 {
		if r := <-results; r.Outcome != HoldAllowedOnce {
			t.Fatalf("capped waiter ended with %+v, want HoldAllowedOnce", r)
		}
	}
}
