package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress/classify"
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

// Regression test for T0656 #1: HTTP-scoped AllowOnceTarget must preserve
// method/path scoping and count for both zero-waiter and waiting holds
// (CONNECT and plain-HTTP), and unscoped AllowOnceTarget must preserve
// remaining uses when count > 1.
func TestHoldAllowOnceTargetPreservesHTTPScopeAndCount(t *testing.T) {
	t.Run("zero-waiter scoped once preserves method path and count", func(t *testing.T) {
		eng, err := NewEngine(Config{
			Session: "devbox/once-scoped-zero",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Unknown: UnknownAsk, Hold: "1s", AskOpen: "5m"},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		hm := NewHoldManager(eng, HoldOptions{})
		defer hm.Close()

		res := hm.OpenWithoutWaiting("scoped.example", 443)
		if res.Outcome != HoldTimedOut {
			t.Fatalf("OpenWithoutWaiting = %+v, want HoldTimedOut", res)
		}
		if err := hm.AllowOnceTarget("GET scoped.example/v1/*", 2); err != nil {
			t.Fatalf("AllowOnceTarget: %v", err)
		}
		if snap := hm.Snapshot(); len(snap.Held) != 0 {
			t.Fatalf("zero-waiter hold stayed open: %+v", snap.Held)
		}
		// CONNECT must intercept (not splice unscoped).
		if dec := eng.DecideForFlow(Request{Host: "scoped.example", Port: 443}); dec.Action != ActionAllow || dec.Mode != ModeIntercept || !strings.HasPrefix(dec.Rule, "once:scope:") {
			t.Fatalf("DecideForFlow = %+v, want allow/intercept with once:scope: rule", dec)
		}
		// Disallowed method/path is rejected and must not consume a use.
		if dec := eng.DecideHTTPForFlow(Request{Host: "scoped.example", Port: 443, Method: http.MethodPost, Path: "/exfil"}); dec.Action != ActionDeny {
			t.Fatalf("POST /exfil = %+v, want deny", dec)
		}
		// Both allowed uses succeed; 3rd is denied.
		for i := range 2 {
			if dec := eng.DecideHTTPForFlow(Request{Host: "scoped.example", Port: 443, Method: http.MethodGet, Path: "/v1/ok"}); dec.Action != ActionAllow {
				t.Fatalf("GET /v1/ok #%d = %+v, want allow", i+1, dec)
			}
		}
		if dec := eng.DecideHTTPForFlow(Request{Host: "scoped.example", Port: 443, Method: http.MethodGet, Path: "/v1/ok"}); dec.Action != ActionDeny {
			t.Fatalf("3rd GET /v1/ok = %+v, want deny after 2 uses consumed", dec)
		}
	})

	t.Run("waiting CONNECT hold enforces scoped once inside intercepted TLS", func(t *testing.T) {
		upCA, err := NewSessionCA()
		if err != nil {
			t.Fatalf("NewSessionCA upstream: %v", err)
		}
		up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok:" + r.Method + ":" + r.URL.Path))
		}))
		up.TLS = upCA.TLSConfigForHost("scoped-tls.example", false)
		up.StartTLS()
		defer up.Close()
		upAddr := strings.TrimPrefix(up.URL, "https://")

		eng, err := NewEngine(Config{
			Session: "devbox/once-scoped-connect",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Unknown: UnknownAsk, Hold: "5s", AskOpen: "5m"},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		ca, err := NewSessionCA()
		if err != nil {
			t.Fatalf("NewSessionCA: %v", err)
		}
		ap, err := NewAddressPolicyWithHosts(nil)
		if err != nil {
			t.Fatalf("NewAddressPolicyWithHosts: %v", err)
		}
		sd := &SafeDialer{
			Addrs:    ap,
			Resolver: staticTestResolver{netip.MustParseAddr("93.184.216.34")},
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, upAddr)
			},
		}
		srv, err := NewServer(ServerOptions{
			Engine:      eng,
			Addrs:       ap,
			CA:          ca,
			Dialer:      sd,
			UpstreamTLS: &tls.Config{RootCAs: upCA.CertPool()},
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		t.Cleanup(srv.Close)
		ps := httptest.NewServer(srv)
		defer ps.Close()
		proxyURL, _ := url.Parse(ps.URL)
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM([]byte(ca.CertPEM()))
		hc := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(proxyURL),
				TLSClientConfig: &tls.Config{RootCAs: pool},
			},
		}
		defer hc.CloseIdleConnections()

		// Start a CONNECT+POST /exfil request that blocks in hold.
		type respOut struct {
			status int
			err    error
		}
		postCh := make(chan respOut, 1)
		go func() {
			resp, rerr := hc.Post("https://scoped-tls.example/exfil", "text/plain", strings.NewReader("secret"))
			if rerr != nil {
				postCh <- respOut{err: rerr}
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			postCh <- respOut{status: resp.StatusCode}
		}()

		held := waitForSingleHold(t, srv.Holds)
		waitForWaiters(t, srv.Holds, held[0].ID, 1)

		if err := srv.Holds.AllowOnceTarget("GET scoped-tls.example/v1/*", 2); err != nil {
			t.Fatalf("AllowOnceTarget: %v", err)
		}
		out := <-postCh
		if out.err != nil || out.status != http.StatusForbidden {
			t.Fatalf("waiting POST /exfil = (%d, %v), want 403 Forbidden", out.status, out.err)
		}
		// Both scoped GET /v1/* requests must still succeed (count=2 preserved).
		for i := range 2 {
			resp, rerr := hc.Get("https://scoped-tls.example/v1/item")
			if rerr != nil {
				t.Fatalf("GET /v1/item #%d: %v", i+1, rerr)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || string(body) != "ok:GET:/v1/item" {
				t.Fatalf("GET /v1/item #%d = (%d, %q), want 200 ok:GET:/v1/item", i+1, resp.StatusCode, body)
			}
		}
	})

	t.Run("waiting plain-HTTP hold enforces scoped once", func(t *testing.T) {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("plain:" + r.Method + ":" + r.URL.Path))
		}))
		defer up.Close()
		upAddr := strings.TrimPrefix(up.URL, "http://")

		toml := `
session = "devbox/once-scoped-plain"
[sandbox]
preset = "locked"
[network]
unknown = "ask"
hold = "5s"
ask_open = "5m"
`
		srv, proxyAddr := newHoldTestServer(t, toml, upAddr)
		proxyURL, _ := url.Parse("http://" + proxyAddr)
		hc := &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		}
		defer hc.CloseIdleConnections()

		statusCh := make(chan int, 1)
		errCh := make(chan error, 1)
		go func() {
			resp, rerr := hc.Post("http://plain-scoped.example/exfil", "text/plain", strings.NewReader("nope"))
			if rerr != nil {
				errCh <- rerr
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			statusCh <- resp.StatusCode
		}()
		held := waitForSingleHold(t, srv.Holds)
		waitForWaiters(t, srv.Holds, held[0].ID, 1)

		if err := srv.Holds.AllowOnceTarget("GET plain-scoped.example:80/v1/*", 1); err != nil {
			t.Fatalf("AllowOnceTarget: %v", err)
		}
		select {
		case rerr := <-errCh:
			t.Fatalf("waiting plain POST /exfil error: %v", rerr)
		case st := <-statusCh:
			if st != http.StatusForbidden {
				t.Fatalf("waiting plain POST /exfil status = %d, want 403", st)
			}
		}
		// Matching plain-HTTP GET consumes the preserved --once use.
		resp, err := hc.Get("http://plain-scoped.example/v1/ok")
		if err != nil {
			t.Fatalf("GET /v1/ok: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "plain:GET:/v1/ok" {
			t.Fatalf("GET /v1/ok = (%d, %q), want 200 plain:GET:/v1/ok", resp.StatusCode, body)
		}
	})

	t.Run("unscoped AllowOnceTarget preserves remaining count uses", func(t *testing.T) {
		eng, err := NewEngine(Config{
			Session: "devbox/once-unscoped-count",
			Sandbox: SandboxConfig{Preset: PresetLocked},
			Network: NetworkConfig{Unknown: UnknownAsk, Hold: "5s", AskOpen: "5m"},
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		hm := NewHoldManager(eng, HoldOptions{})
		defer hm.Close()

		waitDone := make(chan HoldResult, 1)
		go func() {
			waitDone <- hm.Wait(context.Background(), "multi-count.example", 443, false)
		}()
		held := waitForSingleHold(t, hm)
		waitForWaiters(t, hm, held[0].ID, 1)

		if err := hm.AllowOnceTarget("multi-count.example:443", 3); err != nil {
			t.Fatalf("AllowOnceTarget: %v", err)
		}
		if res := <-waitDone; res.Outcome != HoldAllowedOnce {
			t.Fatalf("waiting flow = %+v, want HoldAllowedOnce", res)
		}
		// Two remaining uses must still be available.
		for i := range 2 {
			if dec := eng.DecideForFlow(Request{Host: "multi-count.example", Port: 443}); dec.Action != ActionAllow {
				t.Fatalf("remaining flow #%d = %+v, want allow", i+1, dec)
			}
		}
		if dec := eng.DecideForFlow(Request{Host: "multi-count.example", Port: 443}); dec.Action != ActionDeny {
			t.Fatalf("4th flow = %+v, want deny", dec)
		}
	})
}

// Regression test for T0656 #14: a late classifier --once allow reconciled via
// ReconcilePolicy must remove a zero-waiter open hold without consuming the
// --once use or letting ask_open expiry record a refusal.
func TestReconcilePolicyRemovesZeroWaiterHoldForLateOnceAllow(t *testing.T) {
	eng, err := NewEngine(Config{
		Session: "devbox/late-once-zero",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Unknown: UnknownClassify,
			Hold:    "1s",
			AskOpen: "5m",
		},
		Classifier: api.ClassifierConfig{
			Judge:   api.ClassifierJudgeCommand,
			Command: "echo allow",
			Unsure:  api.ClassifierUnsureAsk,
		},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	clk := newManualHoldClock()
	srv, err := NewServer(ServerOptions{
		Engine: eng,
		Holds:  NewHoldManager(eng, HoldOptions{Clock: clk}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// Open a zero-waiter hold (e.g. after transparent wait cap elapsed).
	res := srv.Holds.OpenWithoutWaiting("late-once.example", 443)
	if res.Outcome != HoldTimedOut {
		t.Fatalf("OpenWithoutWaiting = %+v, want HoldTimedOut", res)
	}
	if snap := srv.Holds.Snapshot(); len(snap.Held) != 1 || snap.Held[0].Waiting != 0 {
		t.Fatalf("expected 1 zero-waiter hold, got %+v", snap.Held)
	}

	// Simulate late classifier --once allow.
	srv.handleLateClassifierAllow(eng.ReloadGen(), classify.LateAllowEvent{
		Host:   "late-once.example",
		Port:   443,
		Scope:  api.ClassifierScopeOnce,
		Rule:   "classify:judge",
		Reason: "late allow",
	})

	snap := srv.Holds.Snapshot()
	if len(snap.Held) != 0 {
		t.Fatalf("zero-waiter hold stayed open after late --once allow: %+v", snap.Held)
	}
	if snap.Refusals != 0 {
		t.Fatalf("Refusals = %d, want 0", snap.Refusals)
	}
	// The --once grant must remain unconsumed for the agent's retry.
	if dec := eng.DecideForFlow(Request{Host: "late-once.example", Port: 443}); dec.Action != ActionAllow {
		t.Fatalf("retry DecideForFlow = %+v, want allow", dec)
	}
	if dec := eng.DecideForFlow(Request{Host: "late-once.example", Port: 443}); dec.Action != ActionDeny {
		t.Fatalf("2nd flow after retry = %+v, want deny", dec)
	}
}

func TestHoldPolicyAllowOnceMultiWaiterAndZeroWaiter(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "http://")

	toml := `
session = "devbox/once-cli"
[sandbox]
preset = "locked"
[network]
unknown = "ask"
hold = "5s"
ask_open = "5m"
`
	srv, proxyAddr := newHoldTestServer(t, toml, upAddr)

	// Part A: policy allow <host> --once with 4 coalesced waiters releases ALL 4
	// waiters and closes the hold (matching AnswerOnce and --once help).
	const n = 4
	statuses := make(chan int, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, _, conn, err := doConnect(t, proxyAddr, "multi-once.example:8443", 4*time.Second)
			if conn != nil {
				_ = conn.Close()
			}
			if err != nil {
				statuses <- -1
				return
			}
			statuses <- st
		}()
	}
	held := waitForSingleHold(t, srv.Holds)
	_ = waitForWaiters(t, srv.Holds, held[0].ID, n)

	if err := srv.Holds.AllowOnceTarget("multi-once.example:8443", 0); err != nil {
		t.Fatalf("AllowOnceTarget multi-waiter: %v", err)
	}
	wg.Wait()
	close(statuses)
	for st := range statuses {
		if st != http.StatusOK {
			t.Fatalf("multi-waiter flow got status %d, want 200", st)
		}
	}
	if snap := srv.Holds.Snapshot(); len(snap.Held) != 0 {
		t.Fatalf("hold still open after AllowOnceTarget multi-waiter: %+v", snap.Held)
	}

	// Next flow must open a NEW hold (no leftover once use).
	setTestHoldTimeout(srv.Engine, 80*time.Millisecond)
	st, _, conn, err := doConnect(t, proxyAddr, "multi-once.example:8443", 2*time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	if err != nil || st != http.StatusForbidden {
		t.Fatalf("5th flow after multi-waiter --once: status=%d err=%v, want 403", st, err)
	}

	// Part B: 0-waiter open hold (in ask_open) cleared by policy allow --once,
	// leaving 1 --once use for retry and recording 0 refusals.
	heldZero := waitForSingleHold(t, srv.Holds)
	if heldZero[0].Waiting != 0 {
		t.Fatalf("expected 0 waiters on ask_open hold, got %d", heldZero[0].Waiting)
	}
	if err := srv.Holds.AllowOnceTarget("multi-once.example:8443", 0); err != nil {
		t.Fatalf("AllowOnceTarget zero-waiter: %v", err)
	}
	snap := srv.Holds.Snapshot()
	if len(snap.Held) != 0 {
		t.Fatalf("0-waiter hold remained open after AllowOnceTarget: %+v", snap.Held)
	}
	if snap.Refusals != 0 {
		t.Fatalf("Refusals = %d, want 0", snap.Refusals)
	}
	// Retry succeeds once.
	st, _, conn, err = doConnect(t, proxyAddr, "multi-once.example:8443", 2*time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	if err != nil || st != http.StatusOK {
		t.Fatalf("retry after zero-waiter AllowOnceTarget: status=%d err=%v, want 200", st, err)
	}
	// Following flow is held again.
	st, _, conn, err = doConnect(t, proxyAddr, "multi-once.example:8443", 2*time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	if err != nil || st != http.StatusForbidden {
		t.Fatalf("flow after retry consumed --once: status=%d err=%v, want 403", st, err)
	}
}
