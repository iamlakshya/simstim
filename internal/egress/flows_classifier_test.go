package egress

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress/classify"
)

func testClassifyPolicy(unsure, maxScope string, denies []string) Config {
	rdapOff := false
	return Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Unknown: UnknownClassify,
			Deny:    denies,
		},
		Classifier: api.ClassifierConfig{
			Judge:    api.ClassifierJudgeCommand,
			Command:  "/bin/true",
			Unsure:   unsure,
			MaxScope: maxScope,
			Timeout:  "2s",
			Rate:     30,
			RDAP:     &rdapOff,
		},
	}
}

func TestClassifierForegroundAllowRacingWithTighteningReload(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		scope     string
		reloadCfg Config
	}{
		{
			name:  "session_scope_vs_explicit_deny",
			scope: api.ClassifierScopeSession,
			reloadCfg: testClassifyPolicy(
				api.ClassifierUnsureDeny, api.ClassifierScopeSession,
				[]string{"docs.race.example"},
			),
		},
		{
			name:  "once_scope_vs_lockdown",
			scope: api.ClassifierScopeOnce,
			reloadCfg: Config{
				Session: "s1",
				Sandbox: SandboxConfig{Preset: PresetLocked},
				Network: NetworkConfig{Unknown: UnknownDeny},
			},
		},
		{
			name:  "session_scope_vs_lockdown",
			scope: api.ClassifierScopeSession,
			reloadCfg: Config{
				Session: "s1",
				Sandbox: SandboxConfig{Preset: PresetLocked},
				Network: NetworkConfig{Unknown: UnknownDeny},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var upstreamHits atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				upstreamHits.Add(1)
				_, _ = io.WriteString(w, "should-not-reach")
			}))
			defer upstream.Close()
			upURL, _ := url.Parse(upstream.URL)

			entered := make(chan struct{})
			release := make(chan struct{})
			var judgeCalls atomic.Int32
			judge := scriptedJudge{fn: func(_ context.Context, _ classify.JudgeRequest) (classify.JudgeAnswer, error) {
				if judgeCalls.Add(1) == 1 {
					close(entered)
					<-release
				}
				return classify.JudgeAnswer{
					Decision: classify.DecisionAllow,
					Reason:   "stale judge allow",
					Scope:    tc.scope,
				}, nil
			}}

			eng, err := NewEngine(testClassifyPolicy(api.ClassifierUnsureDeny, api.ClassifierScopeSession, nil))
			if err != nil {
				t.Fatalf("NewEngine: %v", err)
			}
			addrs, err := NewAddressPolicyWithHosts(nil)
			if err != nil {
				t.Fatalf("NewAddressPolicyWithHosts: %v", err)
			}
			dialer := NewSafeDialer(addrs, eng)
			dialer.Resolver = &countingResolver{ips: map[string][]netip.Addr{
				"docs.race.example": {netip.MustParseAddr("93.184.216.34")},
			}}
			dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, upURL.Host)
			}

			srv, err := NewServer(ServerOptions{
				Engine: eng,
				Addrs:  addrs,
				Dialer: dialer,
				Judge:  judge,
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			defer srv.Close()

			proxySrv := httptest.NewServer(srv)
			defer proxySrv.Close()
			proxyURL, _ := url.Parse(proxySrv.URL)
			client := &http.Client{
				Timeout:   5 * time.Second,
				Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
			}

			type respResult struct {
				status int
				err    error
			}
			resCh := make(chan respResult, 1)
			go func() {
				resp, rerr := client.Get("http://docs.race.example/page")
				if rerr != nil {
					resCh <- respResult{err: rerr}
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				resCh <- respResult{status: resp.StatusCode}
			}()

			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("judge did not start in time")
			}

			reloadDone := make(chan error, 1)
			go func() {
				reloadDone <- srv.ReloadPolicy(tc.reloadCfg)
			}()
			// Wait until Engine.Reload has incremented reloadGen so ReloadPolicy
			// has published the new policy while the old judge is still blocked.
			deadline := time.Now().Add(3 * time.Second)
			for eng.ReloadGen() == 0 {
				if time.Now().After(deadline) {
					t.Fatal("ReloadPolicy did not advance reloadGen in time")
				}
				time.Sleep(5 * time.Millisecond)
			}

			// Release the stale in-flight judge call.
			close(release)

			if rerr := <-reloadDone; rerr != nil {
				t.Fatalf("ReloadPolicy: %v", rerr)
			}
			res := <-resCh
			if res.err != nil {
				t.Fatalf("HTTP GET err = %v, want 403 response", res.err)
			}
			if res.status != http.StatusForbidden {
				t.Fatalf("stale judge HTTP status = %d, want 403", res.status)
			}
			if got := upstreamHits.Load(); got != 0 {
				t.Fatalf("upstreamHits = %d, want 0", got)
			}
			if dec := eng.Decide(Request{Host: "docs.race.example", Port: 80}); dec.Action == ActionAllow {
				t.Fatalf("stale judge leaked allow into reloaded Engine: %+v", dec)
			}
		})
	}

	t.Run("transparent_foreground_session_vs_lockdown", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		var dialed atomic.Int32
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				dialed.Add(1)
				_ = c.Close()
			}
		}()

		entered := make(chan struct{})
		release := make(chan struct{})
		judge := scriptedJudge{fn: func(_ context.Context, _ classify.JudgeRequest) (classify.JudgeAnswer, error) {
			close(entered)
			<-release
			return classify.JudgeAnswer{
				Decision: classify.DecisionAllow,
				Reason:   "stale transparent judge allow",
				Scope:    api.ClassifierScopeSession,
			}, nil
		}}

		eng, err := NewEngine(testClassifyPolicy(api.ClassifierUnsureDeny, api.ClassifierScopeSession, nil))
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		addrs, err := NewAddressPolicyWithHosts(nil)
		if err != nil {
			t.Fatalf("NewAddressPolicyWithHosts: %v", err)
		}
		dialer := NewSafeDialer(addrs, eng)
		dialer.Resolver = &countingResolver{ips: map[string][]netip.Addr{
			"trans.race.example": {netip.MustParseAddr("93.184.216.34")},
		}}
		dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
		}
		srv, err := NewServer(ServerOptions{
			Engine:               eng,
			Addrs:                addrs,
			Dialer:               dialer,
			Judge:                judge,
			TransparentJudgeWait: 3 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		defer srv.Close()

		c1, c2 := net.Pipe()
		defer c1.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.HandleTransparent(context.Background(), c2, "trans.race.example", 8443)
		}()
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("transparent judge did not start")
		}
		reloadDone := make(chan error, 1)
		go func() {
			reloadDone <- srv.ReloadPolicy(Config{
				Session: "s1",
				Sandbox: SandboxConfig{Preset: PresetLocked},
				Network: NetworkConfig{Unknown: UnknownDeny},
			})
		}()
		deadline := time.Now().Add(3 * time.Second)
		for eng.ReloadGen() == 0 {
			if time.Now().After(deadline) {
				t.Fatal("ReloadPolicy did not advance reloadGen in time")
			}
			time.Sleep(5 * time.Millisecond)
		}
		close(release)
		if rerr := <-reloadDone; rerr != nil {
			t.Fatalf("ReloadPolicy: %v", rerr)
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("transparent flow did not exit")
		}
		if got := dialed.Load(); got != 0 {
			t.Fatalf("transparent upstream dialed = %d, want 0", got)
		}
		if dec := eng.Decide(Request{Host: "trans.race.example", Port: 8443}); dec.Action == ActionAllow {
			t.Fatalf("stale transparent judge leaked allow into reloaded Engine: %+v", dec)
		}
	})
}

func TestClassifierLateAllowRacingWithReload(t *testing.T) {
	t.Parallel()

	for _, scope := range []string{api.ClassifierScopeSession, api.ClassifierScopeOnce} {
		t.Run("scope_"+scope, func(t *testing.T) {
			t.Parallel()

			entered := make(chan struct{})
			release := make(chan struct{})
			judge := scriptedJudge{fn: func(_ context.Context, _ classify.JudgeRequest) (classify.JudgeAnswer, error) {
				select {
				case <-entered:
				default:
					close(entered)
				}
				<-release
				return classify.JudgeAnswer{
					Decision: classify.DecisionAllow,
					Reason:   "late judge allow",
					Scope:    scope,
				}, nil
			}}

			var audits auditRecorder
			eng, err := NewEngine(testClassifyPolicy(api.ClassifierUnsureDeny, api.ClassifierScopeSession, nil))
			if err != nil {
				t.Fatalf("NewEngine: %v", err)
			}
			addrs, err := NewAddressPolicyWithHosts(nil)
			if err != nil {
				t.Fatalf("NewAddressPolicyWithHosts: %v", err)
			}
			dialer := NewSafeDialer(addrs, eng)
			dialer.Resolver = &countingResolver{ips: map[string][]netip.Addr{
				"late.race.example": {netip.MustParseAddr("93.184.216.34")},
			}}

			srv, err := NewServer(ServerOptions{
				Engine:               eng,
				Addrs:                addrs,
				Dialer:               dialer,
				Judge:                judge,
				Audit:                audits.add,
				TransparentJudgeWait: 30 * time.Millisecond,
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			defer srv.Close()

			// Transparent flow times out waiting on judge (30ms) while the
			// background judge goroutine stays in flight.
			c1, c2 := net.Pipe()
			defer c1.Close()
			flowDone := make(chan struct{})
			go func() {
				defer close(flowDone)
				srv.HandleTransparent(context.Background(), c2, "late.race.example", 8443)
			}()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("background judge did not start")
			}
			select {
			case <-flowDone:
			case <-time.After(3 * time.Second):
				t.Fatal("transparent flow did not time out within cap")
			}

			// Start ReloadPolicy tightening to lockdown while the old classifier's
			// background judge goroutine is still running.
			reloadDone := make(chan error, 1)
			go func() {
				reloadDone <- srv.ReloadPolicy(Config{
					Session: "s1",
					Sandbox: SandboxConfig{Preset: PresetLocked},
					Network: NetworkConfig{Unknown: UnknownDeny},
				})
			}()
			deadline := time.Now().Add(3 * time.Second)
			for eng.ReloadGen() == 0 {
				if time.Now().After(deadline) {
					t.Fatal("ReloadPolicy did not advance reloadGen in time")
				}
				time.Sleep(5 * time.Millisecond)
			}

			// Release the old background judge; old.Close() waits for it via bgWG.
			close(release)
			select {
			case rerr := <-reloadDone:
				if rerr != nil {
					t.Fatalf("ReloadPolicy: %v", rerr)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("ReloadPolicy deadlocked waiting on old classifier")
			}

			if dec := eng.DecideForFlow(Request{Host: "late.race.example", Port: 8443}); dec.Action == ActionAllow {
				t.Fatalf("late allow leaked into reloaded policy (scope=%s): %+v", scope, dec)
			}
			for _, ev := range audits.snapshot() {
				if ev.Host == "late.race.example" && ev.Decision == string(ActionAllow) {
					t.Fatalf("unexpected allow audit emitted by stale late allow: %+v", ev)
				}
			}
		})
	}
}

func TestHoldClassifierUnsureDenyAndSwitchToClassify(t *testing.T) {
	t.Parallel()

	// 1. Switching classifier.unsure from "ask" to "deny" refuses existing holds
	// and rejects subsequent Wait / OpenWithoutWaiting attempts.
	unsureJudge := scriptedJudge{fn: func(_ context.Context, _ classify.JudgeRequest) (classify.JudgeAnswer, error) {
		return classify.JudgeAnswer{Decision: classify.DecisionUnsure, Reason: "ambiguous"}, nil
	}}
	eng, err := NewEngine(testClassifyPolicy(api.ClassifierUnsureAsk, api.ClassifierScopeOnce, nil))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	srv, err := NewServer(ServerOptions{Engine: eng, Judge: unsureJudge})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	waitResCh := make(chan HoldResult, 1)
	go func() {
		waitResCh <- srv.Holds.Wait(context.Background(), "unsure.example.com", 443, false)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for len(srv.Holds.Snapshot().Held) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("hold did not open under classifier.unsure=ask")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := srv.ReloadPolicy(testClassifyPolicy(api.ClassifierUnsureDeny, api.ClassifierScopeOnce, nil)); err != nil {
		t.Fatalf("ReloadPolicy unsure=deny: %v", err)
	}
	select {
	case res := <-waitResCh:
		if res.Outcome != HoldRefused {
			t.Fatalf("existing hold outcome after unsure=deny = %v, want HoldRefused", res.Outcome)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("existing hold waiter did not unblock after unsure=deny")
	}
	if held := srv.Holds.Snapshot().Held; len(held) != 0 {
		t.Fatalf("expected 0 open holds after unsure=deny, got %+v", held)
	}
	if res := srv.Holds.Wait(context.Background(), "late-wait.example.com", 443, false); res.Outcome != HoldRefused {
		t.Fatalf("new Wait after unsure=deny = %+v, want HoldRefused", res)
	}
	if res := srv.Holds.OpenWithoutWaiting("late-open.example.com", 443); res.Outcome != HoldRefused {
		t.Fatalf("OpenWithoutWaiting after unsure=deny = %+v, want HoldRefused", res)
	}
	if held := srv.Holds.Snapshot().Held; len(held) != 0 {
		t.Fatalf("expected 0 open holds after refused new calls, got %+v", held)
	}
	if err := srv.Holds.AllowOnceTarget("late-once.example.com", 1); err != nil {
		t.Fatalf("AllowOnceTarget: %v", err)
	}
	if dec := eng.Decide(Request{Host: "late-once.example.com", Port: 443}); eng.AllowsHoldForUnknown(dec) {
		t.Fatalf("AllowsHoldForUnknown(%+v) = true under unsure=deny, want false", dec)
	}

	// 2. Switching unknown from "ask" to "classify" retires pre-existing holds so
	// they cannot bypass Step 2 fixed denies or the new classifier.
	eng2, err := NewEngine(Config{
		Session: "s2",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{Unknown: UnknownAsk},
	})
	if err != nil {
		t.Fatalf("NewEngine ask: %v", err)
	}
	srv2, err := NewServer(ServerOptions{Engine: eng2, Judge: unsureJudge})
	if err != nil {
		t.Fatalf("NewServer ask: %v", err)
	}
	defer srv2.Close()

	waitResCh2 := make(chan HoldResult, 1)
	go func() {
		waitResCh2 <- srv2.Holds.Wait(context.Background(), "githuh.com", 443, false)
	}()
	deadline = time.Now().Add(3 * time.Second)
	for len(srv2.Holds.Snapshot().Held) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("hold did not open under unknown=ask")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := srv2.ReloadPolicy(testClassifyPolicy(api.ClassifierUnsureAsk, api.ClassifierScopeOnce, nil)); err != nil {
		t.Fatalf("ReloadPolicy ask->classify: %v", err)
	}
	select {
	case res := <-waitResCh2:
		if res.Outcome != HoldRefused {
			t.Fatalf("pre-existing ask hold after switching to classify = %v, want HoldRefused", res.Outcome)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pre-existing ask hold did not unblock after switching to classify")
	}
	if held := srv2.Holds.Snapshot().Held; len(held) != 0 {
		t.Fatalf("expected 0 open holds after ask->classify switch, got %+v", held)
	}
}

func TestReloadPolicyEvictsActiveClassifierJudgeFlow(t *testing.T) {
	t.Parallel()

	for _, scope := range []string{api.ClassifierScopeOnce, api.ClassifierScopeSession} {
		t.Run("scope_"+scope, func(t *testing.T) {
			t.Parallel()

			// Upstream echo/hold TCP listener on non-443 port (plain CONNECT splice).
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()
			upReady := make(chan struct{})
			upRelease := make(chan struct{})
			defer close(upRelease)
			go func() {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				defer c.Close()
				_, _ = io.WriteString(c, "READY\n")
				close(upReady)
				<-upRelease
			}()

			judge := scriptedJudge{fn: func(_ context.Context, _ classify.JudgeRequest) (classify.JudgeAnswer, error) {
				return classify.JudgeAnswer{
					Decision: classify.DecisionAllow,
					Reason:   "judge allow stream",
					Scope:    scope,
				}, nil
			}}

			eng, err := NewEngine(testClassifyPolicy(api.ClassifierUnsureDeny, api.ClassifierScopeSession, nil))
			if err != nil {
				t.Fatalf("NewEngine: %v", err)
			}
			addrs, err := NewAddressPolicyWithHosts(nil)
			if err != nil {
				t.Fatalf("NewAddressPolicyWithHosts: %v", err)
			}
			dialer := NewSafeDialer(addrs, eng)
			dialer.Resolver = &countingResolver{ips: map[string][]netip.Addr{
				"stream.judge.example": {netip.MustParseAddr("93.184.216.34")},
			}}
			dialer.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
			}

			srv, err := NewServer(ServerOptions{
				Engine: eng,
				Addrs:  addrs,
				Dialer: dialer,
				Judge:  judge,
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			defer srv.Close()

			proxySrv := httptest.NewServer(srv)
			defer proxySrv.Close()
			proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")

			conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := fmt.Fprintf(conn, "CONNECT stream.judge.example:8443 HTTP/1.1\r\nHost: stream.judge.example:8443\r\n\r\n"); err != nil {
				t.Fatalf("write CONNECT: %v", err)
			}
			br := bufio.NewReader(conn)
			statusLine, err := br.ReadString('\n')
			if err != nil || !strings.Contains(statusLine, "200") {
				t.Fatalf("CONNECT status = %q err=%v, want 200", statusLine, err)
			}
			for {
				line, lerr := br.ReadString('\n')
				if lerr != nil {
					t.Fatalf("read CONNECT headers: %v", lerr)
				}
				if line == "\r\n" {
					break
				}
			}
			banner, err := br.ReadString('\n')
			if err != nil || strings.TrimSpace(banner) != "READY" {
				t.Fatalf("stream banner = %q err=%v, want READY", banner, err)
			}
			<-upReady

			// ReloadPolicy tightening to lockdown must evict the active
			// classify:judge flow immediately.
			if err := srv.ReloadPolicy(Config{
				Session: "s1",
				Sandbox: SandboxConfig{Preset: PresetLocked},
				Network: NetworkConfig{Unknown: UnknownDeny},
			}); err != nil {
				t.Fatalf("ReloadPolicy: %v", err)
			}

			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 16)
			if n, rerr := br.Read(buf); rerr == nil {
				t.Fatalf("expected evicted classify:judge flow to close, read %d bytes", n)
			}
			deadline := time.Now().Add(2 * time.Second)
			for len(srv.flows.snapshot()) != 0 {
				if time.Now().After(deadline) {
					t.Fatalf("active flows did not drain after eviction: %d", len(srv.flows.snapshot()))
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

// Regression test for T0656 #7: explicit HTTP-scoped --once grants lift Step 2
// fixed classifier path denies (such as Discord webhooks) just like scoped
// allow/grant rules.
func TestClassifierScopedOnceLiftsFixedPathDeny(t *testing.T) {
	t.Parallel()

	eng, err := NewEngine(testClassifyPolicy(api.ClassifierUnsureDeny, api.ClassifierScopeOnce, nil))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	srv, err := NewServer(ServerOptions{
		Engine: eng,
		Judge: funcJudge(func(context.Context, classify.JudgeRequest) (classify.JudgeAnswer, error) {
			return classify.JudgeAnswer{Decision: classify.DecisionDeny}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// Sanity check: unscoped host allow still hits fixed classifier path deny on Discord webhooks.
	if _, denied := srv.checkClassifierPath("discord.com", http.MethodPost, "/api/webhooks/123/abc", "allow:discord.com", ""); !denied {
		t.Fatal("expected fixed classifier path deny for unscoped allow on discord.com/api/webhooks")
	}
	// Consumed scoped --once grant lifts the fixed path deny.
	if _, denied := srv.checkClassifierPath("discord.com", http.MethodPost, "/api/webhooks/123/abc", "once:POST discord.com/api/webhooks/*", "once:scope:POST discord.com/api/webhooks/*"); denied {
		t.Fatal("consumed scoped --once grant was wrongly overridden by fixed classifier path deny")
	}
	// Unconsumed tunnel peek ("once:scope:...") must NOT lift the fixed path deny.
	if _, denied := srv.checkClassifierPath("discord.com", http.MethodPost, "/api/webhooks/123/abc", "once:scope:POST discord.com/api/webhooks/*", ""); !denied {
		t.Fatal("unconsumed once:scope: tunnel peek wrongly lifted fixed classifier path deny")
	}
}

// Regression test for T0656 #15: reload-window nil/stale classifier denials
// audit in classifyExplicit and actively refuse the client conn in classifyTransparent.
func TestClassifierReloadWindowAuditsAndRefusesTransparent(t *testing.T) {
	t.Parallel()

	eng, err := NewEngine(testClassifyPolicy(api.ClassifierUnsureDeny, api.ClassifierScopeOnce, nil))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	var audits []AuditEvent
	srv, err := NewServer(ServerOptions{
		Engine: eng,
		Judge: funcJudge(func(context.Context, classify.JudgeRequest) (classify.JudgeAnswer, error) {
			return classify.JudgeAnswer{Decision: classify.DecisionAllow}, nil
		}),
		Audit: func(ev AuditEvent) {
			audits = append(audits, ev)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// Simulate mid-reload window where active classifier is nil.
	srv.swapClassifier(nil)

	if _, _, ok := srv.classifyExplicit(context.Background(), "reload.example", 443, string(ModeSplice), http.MethodConnect, ""); ok {
		t.Fatal("classifyExplicit succeeded with nil classifier")
	}
	if len(audits) != 1 || audits[0].Rule != "unknown:classify" || audits[0].Host != "reload.example" {
		t.Fatalf("classifyExplicit audit = %+v, want 1 unknown:classify deny", audits)
	}

	// Transparent non-443 flow must close the client connection via refuseTransparent.
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	if _, ok := srv.classifyTransparent(context.Background(), c2, "reload.example", 8443); ok {
		t.Fatal("classifyTransparent succeeded with nil classifier")
	}
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, rerr := c1.Read(b[:]); rerr == nil {
		t.Fatal("classifyTransparent did not close client conn on stale/nil classifier")
	}
}

// Regression test for R2-7a-codex #7: transparent classify + unsure hold shares
// ONE overall transparent wait cap across facts, judge and hold fallback.
func TestTransparentClassifyOverallWaitCapSharedAcrossJudgeAndHold(t *testing.T) {
	t.Parallel()

	cfg := testClassifyPolicy(api.ClassifierUnsureAsk, api.ClassifierScopeOnce, nil)
	cfg.Network.Hold = "5s"
	cfg.Network.AskOpen = "5m"
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	srv, err := NewServer(ServerOptions{
		Engine: eng,
		Judge: funcJudge(func(context.Context, classify.JudgeRequest) (classify.JudgeAnswer, error) {
			time.Sleep(60 * time.Millisecond)
			return classify.JudgeAnswer{Decision: classify.DecisionUnsure, Reason: "not sure"}, nil
		}),
		TransparentJudgeWait: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	start := time.Now()
	_, ok := srv.classifyTransparent(context.Background(), c2, "overall-cap.example", 8443)
	elapsed := time.Since(start)
	if ok {
		t.Fatal("expected transparent classify+hold to time out and refuse")
	}
	// Before the fix, 60ms judge + full 3s transparent hold took ~3.06s.
	// With one shared 120ms transparent budget, total wait must stay well under 1s.
	if elapsed > 600*time.Millisecond {
		t.Fatalf("transparent classify + unsure hold took %v, want <= 600ms (120ms shared cap)", elapsed)
	}
}

type funcJudge func(context.Context, classify.JudgeRequest) (classify.JudgeAnswer, error)

func (f funcJudge) Judge(ctx context.Context, req classify.JudgeRequest) (classify.JudgeAnswer, error) {
	return f(ctx, req)
}

func TestFlowEvictionAndRegistrationRecheckClassifierPath(t *testing.T) {
	t.Parallel()

	eng, err := NewEngine(Config{
		Session: "s1",
		Sandbox: SandboxConfig{Preset: PresetLocked},
		Network: NetworkConfig{
			Allow:   []string{"discord.com"},
			Unknown: UnknownDeny,
		},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	srv, err := NewServer(ServerOptions{
		Engine: eng,
		Judge: funcJudge(func(context.Context, classify.JudgeRequest) (classify.JudgeAnswer, error) {
			return classify.JudgeAnswer{Decision: classify.DecisionDeny, Reason: "unused"}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	webhookCtx, webhookCancel := context.WithCancel(context.Background())
	defer webhookCancel()
	var webhookEvicted atomic.Bool
	unregWebhook, ok := srv.registerFlow(&activeFlow{
		kind:    flowInterceptReq,
		host:    "discord.com",
		port:    443,
		method:  http.MethodPost,
		path:    "/api/webhooks/123456/secret-token",
		cancel:  webhookCancel,
		evicted: &webhookEvicted,
	})
	if !ok {
		t.Fatal("registerFlow rejected allowed discord webhook flow before classify reload")
	}
	defer unregWebhook()

	benignCtx, benignCancel := context.WithCancel(context.Background())
	defer benignCancel()
	unregBenign, ok := srv.registerFlow(&activeFlow{
		kind:   flowInterceptReq,
		host:   "discord.com",
		port:   443,
		method: http.MethodGet,
		path:   "/channels/1",
		cancel: benignCancel,
	})
	if !ok {
		t.Fatal("registerFlow rejected benign discord GET flow")
	}
	defer unregBenign()

	// Reload enabling unknown="classify" while discord.com remains an unscoped host allow.
	classifyCfg := testClassifyPolicy(api.ClassifierUnsureDeny, api.ClassifierScopeOnce, nil)
	classifyCfg.Network.Allow = []string{"discord.com"}
	if err := srv.ReloadPolicy(classifyCfg); err != nil {
		t.Fatalf("ReloadPolicy(classify): %v", err)
	}
	if webhookCtx.Err() == nil || !webhookEvicted.Load() {
		t.Fatal("active discord webhook flow survived ReloadPolicy enabling unknown=classify")
	}
	if benignCtx.Err() != nil {
		t.Fatal("benign discord GET flow was evicted by ReloadPolicy enabling unknown=classify")
	}
	unregWebhook()
	unregBenign()

	// Admission TOCTOU check: registerFlow must reject a new unscoped webhook flow.
	if _, ok := srv.registerFlow(&activeFlow{
		kind:   flowInterceptReq,
		host:   "discord.com",
		port:   443,
		method: http.MethodPost,
		path:   "/api/webhooks/123456/secret-token",
	}); ok {
		t.Fatal("registerFlow admitted discord webhook flow under unscoped allow with unknown=classify")
	}

	// Explicit method/path allow lifts the fixed path deny during both registration and eviction.
	scopedCfg := testClassifyPolicy(api.ClassifierUnsureDeny, api.ClassifierScopeOnce, nil)
	scopedCfg.Network.Allow = []string{"POST discord.com/api/webhooks/**"}
	if err := srv.ReloadPolicy(scopedCfg); err != nil {
		t.Fatalf("ReloadPolicy(scoped allow): %v", err)
	}
	scopedCtx, scopedCancel := context.WithCancel(context.Background())
	defer scopedCancel()
	unregScoped, ok := srv.registerFlow(&activeFlow{
		kind:   flowInterceptReq,
		host:   "discord.com",
		port:   443,
		method: http.MethodPost,
		path:   "/api/webhooks/123456/secret-token",
		cancel: scopedCancel,
	})
	if !ok {
		t.Fatal("registerFlow rejected webhook flow explicitly allowed by scoped rule")
	}
	defer unregScoped()
	if closed := srv.CloseDisallowedFlows(); closed != 0 || scopedCtx.Err() != nil {
		t.Fatalf("CloseDisallowedFlows evicted scoped webhook flow (closed=%d, err=%v)", closed, scopedCtx.Err())
	}
}
