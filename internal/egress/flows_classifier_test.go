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
