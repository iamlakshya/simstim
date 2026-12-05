package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

func newTestPolicyConn(t *testing.T, h Host, handler func(req proto.Request) proto.Response) *Conn {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	c := &Conn{
		Host:     h,
		Features: []string{api.FeaturePolicy, api.FeaturePolicyReplace},
		w:        proto.NewWriter(c2sW),
		stdin:    c2sW,
		pending:  map[uint64]chan proto.Response{},
		done:     make(chan struct{}),
	}
	go func() {
		defer s2cW.Close()
		br := bufio.NewReader(c2sR)
		pw := proto.NewWriter(s2cW)
		for {
			f, err := proto.Read(br)
			if err != nil {
				return
			}
			if f.Type != proto.TRequest {
				continue
			}
			var req proto.Request
			if err := json.Unmarshal(f.Payload, &req); err != nil {
				return
			}
			go func(r proto.Request) {
				resp := handler(r)
				resp.ID = r.ID
				_ = pw.WriteJSON(proto.TResponse, resp)
			}(req)
		}
	}()
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.readLoop(bufio.NewReader(s2cR))
	}()
	t.Cleanup(func() {
		c.Close()
		_ = c2sR.Close()
		_ = s2cR.Close()
	})
	return c
}

func TestWithPolicyStateLockIndependentPathsAndHonoursCancel(t *testing.T) {
	st1 := newIsolatedTestStore(t)
	st2 := newIsolatedTestStore(t)

	held := make(chan struct{})
	release := make(chan struct{})
	done1 := make(chan error, 1)
	go func() {
		done1 <- withPolicyStateLock(context.Background(), st1.PolicyPendingPath(), func() error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held

	// An unrelated path/store must not block behind st1's lock.
	otherDone := make(chan error, 1)
	go func() {
		otherDone <- withPolicyStateLock(context.Background(), st2.LaptopLockdownPath(), func() error {
			return nil
		})
	}()
	select {
	case err := <-otherDone:
		if err != nil {
			t.Fatalf("unrelated store lock failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("withPolicyStateLock serialised unrelated stores")
	}

	// Waiting on the same path must honour a short context deadline instead of blocking forever.
	cctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := withPolicyStateLock(cctx, st1.PolicyPendingPath(), func() error { return nil })
	close(release)
	if err1 := <-done1; err1 != nil {
		t.Fatalf("first lock holder error: %v", err1)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("contended lock with short deadline = %v, want DeadlineExceeded", err)
	}
}

func TestPolicyStateBoundedReads(t *testing.T) {
	st := newIsolatedTestStore(t)
	if err := os.MkdirAll(st.StateDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	big := make([]byte, maxPolicyStateBytes+32)
	for i := range big {
		big[i] = ' '
	}
	if err := os.WriteFile(st.LaptopLockdownPath(), big, 0o600); err != nil {
		t.Fatal(err)
	}
	rec, ok, err := st.loadLaptopLockdown()
	if err == nil || !strings.Contains(err.Error(), "exceeds") || !ok || !rec.Enabled || !rec.All {
		t.Fatalf("oversized lockdown.json = (%+v, %v, %v), want fail-closed size error", rec, ok, err)
	}
	if err := os.WriteFile(st.PolicyPendingPath(), big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadPolicyPending(); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized policy-pending.json = %v, want size error", err)
	}
}

func TestLoadPolicyPendingAndDrainSurfaceCorruptFileError(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	if err := os.MkdirAll(st.StateDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(st.PolicyPendingPath(), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadPolicyPending(); err == nil {
		t.Fatal("LoadPolicyPending swallowed corrupt JSON")
	}
	conn := &Conn{Host: Host{Name: "box"}, Features: []string{api.FeaturePolicyReplace}}
	if _, _, err := DrainPendingPolicyForHost(ctx, Host{Name: "box"}, conn, nil); err == nil {
		t.Fatal("DrainPendingPolicyForHost swallowed corrupt policy-pending.json error")
	}
	if _, err := PushPolicyToHostsWithSettings(ctx, []Host{{Name: "box"}}, Settings{}, PolicyScope{Kind: "profile", Name: "strict"}, false); err == nil {
		t.Fatal("PushPolicyToHostsWithSettings swallowed corrupt policy-pending.json error")
	}
}

func TestSessionPolicyDriftedAndPushPolicyReportInvalidProfileError(t *testing.T) {
	var s Settings
	s.Sandbox.Profile = "missing-profile"
	h := Host{Name: "box"}
	sess := Session{
		ID:         "s1",
		Name:       "dev",
		Alive:      true,
		State:      api.StateWorking,
		Wall:       &api.WallInfo{Level: "process", Driver: "bwrap"},
		LayersHash: "abc123",
	}
	drifted, err := SessionPolicyDrifted(s, &h, sess)
	if err == nil || drifted {
		t.Fatalf("SessionPolicyDrifted = (%v, %v), want (false, error)", drifted, err)
	}

	conn := &Conn{Host: h, Features: []string{api.FeaturePolicyReplace}}
	updated, failed, allOK := pushPolicyOnConn(context.Background(), conn, h, s, []Session{sess}, PolicyScope{Kind: "all"}, true)
	if allOK || len(updated) != 0 || len(failed) != 1 || failed[0].Code != "profile_not_found" {
		t.Fatalf("pushPolicyOnConn(onlyDrifted) = (upd=%v failed=%+v allOK=%v), want 1 profile_not_found failure", updated, failed, allOK)
	}
}

func TestClearPolicyPendingIfGenPreservesNewerConcurrentUpdate(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	en1 := true
	if err := st.MarkPolicyPending(ctx, []string{"box"}, true, &en1); err != nil {
		t.Fatal(err)
	}
	pf1, err := st.LoadPolicyPending()
	if err != nil {
		t.Fatal(err)
	}
	genLayers1 := pf1.Hosts["box"].LayersGen
	genLock1 := pf1.Hosts["box"].LockdownGen

	// Concurrent writer records a newer update while old drain is in flight.
	en2 := false
	if err := st.MarkPolicyPending(ctx, []string{"box"}, true, &en2); err != nil {
		t.Fatal(err)
	}

	// Old drain attempts to clear generation 1 -> must NOT erase generation 2!
	if err := st.ClearPolicyPendingIfGen(ctx, "box", true, genLayers1, true, genLock1); err != nil {
		t.Fatal(err)
	}
	pf2, err := st.LoadPolicyPending()
	if err != nil {
		t.Fatal(err)
	}
	entry := pf2.Hosts["box"]
	if !entry.Layers || entry.Lockdown == nil || *entry.Lockdown != false {
		t.Fatalf("stale clear erased newer pending entry: %+v", entry)
	}

	// Clearing with generation 2 removes the entry.
	if err := st.ClearPolicyPendingIfGen(ctx, "box", true, entry.LayersGen, true, entry.LockdownGen); err != nil {
		t.Fatal(err)
	}
	pf3, err := st.LoadPolicyPending()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pf3.Hosts["box"]; ok {
		t.Fatalf("matching generation did not clear pending entry: %+v", pf3.Hosts["box"])
	}
}

func TestNarrowPolicyPushPreservesHostWidePending(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	if err := st.MarkPolicyPending(ctx, []string{"box"}, true, nil); err != nil {
		t.Fatal(err)
	}
	h := Host{Name: "box", SSH: "box"}
	origDial := dialHostForPolicy
	t.Cleanup(func() { dialHostForPolicy = origDial })
	dialHostForPolicy = func(_ context.Context, host Host) (*Conn, error) {
		return newTestPolicyConn(t, host, func(req proto.Request) proto.Response {
			if req.Op == api.OpLs {
				raw, _ := json.Marshal([]Session{})
				return proto.Response{OK: true, Result: raw}
			}
			return proto.Response{OK: true, Result: json.RawMessage(`{}`)}
		}), nil
	}

	// Narrow profile push with 0 matching sessions must reach box AND NOT clear host-wide pending.
	res, err := PushPolicyToHosts(ctx, []Host{h}, PolicyScope{Kind: "profile", Name: "strict"}, false)
	if err != nil || len(res.Unreached) != 0 {
		t.Fatalf("PushPolicyToHosts(profile) = (%+v, %v), want reached", res, err)
	}
	pf, err := st.LoadPolicyPending()
	if err != nil {
		t.Fatal(err)
	}
	if !pf.Hosts["box"].Layers {
		t.Fatal("narrow profile push cleared host-wide pending layers flag")
	}

	// Host-wide push clears pending.
	res, err = PushPolicyToHosts(ctx, []Host{h}, PolicyScope{Kind: "all"}, false)
	if err != nil || len(res.Unreached) != 0 {
		t.Fatalf("PushPolicyToHosts(all) = (%+v, %v), want reached", res, err)
	}
	pf, err = st.LoadPolicyPending()
	if err != nil {
		t.Fatal(err)
	}
	if pf.Hosts["box"].Layers {
		t.Fatal("host-wide push did not clear pending layers flag")
	}
}

func TestDrainPendingPolicyClearsNonRetryableFailure(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)
	if err := st.MarkPolicyPending(ctx, []string{"box"}, true, nil); err != nil {
		t.Fatal(err)
	}
	h := Host{Name: "box", SSH: "box"}
	sess := Session{
		ID:    "old1",
		Name:  "legacy",
		Alive: true,
		State: api.StateWorking,
		Wall:  &api.WallInfo{Level: "process", Driver: "bwrap"},
	}
	conn := newTestPolicyConn(t, h, func(req proto.Request) proto.Response {
		if req.Op == api.OpPolicyReplace {
			return proto.Response{Error: &proto.Error{Code: "unknown_op", Message: "unsupported"}}
		}
		return proto.Response{OK: true, Result: json.RawMessage(`{}`)}
	})
	if _, _, err := DrainPendingPolicyForHost(ctx, h, conn, []Session{sess}); err != nil {
		t.Fatalf("DrainPendingPolicyForHost: %v", err)
	}
	pf, err := st.LoadPolicyPending()
	if err != nil {
		t.Fatal(err)
	}
	if pf.Hosts["box"].Layers {
		t.Fatal("DrainPendingPolicyForHost left host stuck pending after non-retryable unknown_op failure")
	}

	// Retryable lockdown/layer failures, host reload errors, and session-list
	// errors must all be surfaced while keeping pending entries intact for retry.
	t.Run("surfaces_lockdown_and_layer_delivery_failures", func(t *testing.T) {
		st2 := newIsolatedTestStore(t)
		ctx2 := WithStore(context.Background(), st2)
		en := true
		if err := st2.MarkPolicyPending(ctx2, []string{"box"}, true, &en); err != nil {
			t.Fatal(err)
		}
		sOK := Session{ID: "s-ok", Name: "ok", Alive: true, State: api.StateWorking, Wall: &api.WallInfo{Level: "process", Driver: "bwrap"}}
		sBad := Session{ID: "s-bad", Name: "bad", Alive: true, State: api.StateWorking, Wall: &api.WallInfo{Level: "process", Driver: "bwrap"}}
		c2 := newTestPolicyConn(t, h, func(req proto.Request) proto.Response {
			switch req.Op {
			case api.OpPolicyLockdown:
				raw, _ := json.Marshal(api.PolicyLockdownResult{Failed: []string{"s-bad"}})
				return proto.Response{OK: true, Result: raw}
			case api.OpPolicyReplace:
				var a api.PolicyReplaceArgs
				_ = json.Unmarshal(req.Args, &a)
				if a.ID == "s-bad" {
					return proto.Response{Error: &proto.Error{Code: "internal", Message: "boom"}}
				}
				raw, _ := json.Marshal(api.PolicyReplaceResult{LayersHash: "h1"})
				return proto.Response{OK: true, Result: raw}
			}
			return proto.Response{OK: true, Result: json.RawMessage(`{}`)}
		})
		upd, lck, err := DrainPendingPolicyForHost(ctx2, h, c2, []Session{sOK, sBad})
		if err == nil || !strings.Contains(err.Error(), "lockdown") || !strings.Contains(err.Error(), "s-bad") {
			t.Fatalf("DrainPendingPolicyForHost err = %v, want lockdown + s-bad error", err)
		}
		if upd != 1 || lck != nil {
			t.Fatalf("DrainPendingPolicyForHost counts = (upd=%d lck=%v), want (1, nil)", upd, lck)
		}
		pf2, err := st2.LoadPolicyPending()
		if err != nil {
			t.Fatal(err)
		}
		if !pf2.Hosts["box"].Layers || pf2.Hosts["box"].Lockdown == nil {
			t.Fatalf("failed drain cleared pending entry: %+v", pf2.Hosts["box"])
		}
	})

	t.Run("surfaces_lockdown_rpc_sessions_and_host_reload_errors", func(t *testing.T) {
		st2 := newIsolatedTestStore(t)
		ctx2 := WithStore(context.Background(), st2)
		en := true
		if err := st2.MarkPolicyPending(ctx2, []string{"box"}, true, &en); err != nil {
			t.Fatal(err)
		}
		c2 := newTestPolicyConn(t, h, func(req proto.Request) proto.Response {
			if req.Op == api.OpPolicyLockdown || req.Op == api.OpLs {
				return proto.Response{Error: &proto.Error{Code: "internal", Message: "rpc down"}}
			}
			return proto.Response{OK: true, Result: json.RawMessage(`{}`)}
		})
		if _, _, err := DrainPendingPolicyForHost(ctx2, h, c2, nil); err == nil || !strings.Contains(err.Error(), "lockdown") || !strings.Contains(err.Error(), "list sessions") {
			t.Fatalf("lockdown+sessions err = %v, want both reported", err)
		}

		// Corrupt hosts.toml must surface a reload error for pending layers.
		if err := os.MkdirAll(st2.ConfigDir(), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(st2.HostsPath(), []byte("[[hosts\nbroken = [[\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		c3 := newTestPolicyConn(t, h, func(req proto.Request) proto.Response {
			return proto.Response{OK: true, Result: json.RawMessage(`{}`)}
		})
		_, lck, err := DrainPendingPolicyForHost(ctx2, h, c3, []Session{sess})
		if err == nil || !strings.Contains(err.Error(), "reload host") || lck == nil || !*lck {
			t.Fatalf("corrupt hosts.toml drain = (lck=%v err=%v), want lockdown applied + reload error", lck, err)
		}
		pf2, err := st2.LoadPolicyPending()
		if err != nil {
			t.Fatal(err)
		}
		if !pf2.Hosts["box"].Layers || pf2.Hosts["box"].Lockdown != nil {
			t.Fatalf("after lockdown ok + hosts reload err: %+v, want layers kept and lockdown cleared", pf2.Hosts["box"])
		}
	})
}

func TestPushPolicyBoundsHostAndSessionConcurrency(t *testing.T) {
	st := newIsolatedTestStore(t)
	ctx := WithStore(context.Background(), st)

	const numHosts = 16
	const numSessions = 16
	hosts := make([]Host, numHosts)
	for i := range numHosts {
		hosts[i] = Host{Name: fmt.Sprintf("h-%02d", i), SSH: "box"}
	}
	var hostCur, hostPeak atomic.Int32
	origDial := dialHostForPolicy
	t.Cleanup(func() { dialHostForPolicy = origDial })
	dialHostForPolicy = func(_ context.Context, host Host) (*Conn, error) {
		n := hostCur.Add(1)
		for {
			p := hostPeak.Load()
			if n <= p || hostPeak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		hostCur.Add(-1)
		return nil, errors.New("offline")
	}
	if _, err := PushPolicyToHosts(ctx, hosts, PolicyScope{Kind: "all"}, false); err != nil {
		t.Fatalf("PushPolicyToHosts: %v", err)
	}
	if hostPeak.Load() > policyPushHostConcurrency {
		t.Fatalf("host peak concurrency = %d, want <= %d", hostPeak.Load(), policyPushHostConcurrency)
	}

	var sessCur, sessPeak atomic.Int32
	sessions := make([]Session, numSessions)
	for i := range numSessions {
		sessions[i] = Session{
			ID:    fmt.Sprintf("s%02d", i),
			Name:  fmt.Sprintf("s%02d", i),
			Alive: true,
			State: api.StateWorking,
			Wall:  &api.WallInfo{Level: "process", Driver: "bwrap"},
		}
	}
	h := Host{Name: "box"}
	conn := newTestPolicyConn(t, h, func(req proto.Request) proto.Response {
		if req.Op == api.OpPolicyReplace {
			n := sessCur.Add(1)
			for {
				p := sessPeak.Load()
				if n <= p || sessPeak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(10 * time.Millisecond)
			sessCur.Add(-1)
			raw, _ := json.Marshal(api.PolicyReplaceResult{LayersHash: "ok"})
			return proto.Response{OK: true, Result: raw}
		}
		return proto.Response{OK: true, Result: json.RawMessage(`{}`)}
	})
	upd, failed, allOK := pushPolicyOnConn(ctx, conn, h, Settings{}, sessions, PolicyScope{Kind: "all"}, false)
	if !allOK || len(failed) != 0 || len(upd) != numSessions {
		t.Fatalf("pushPolicyOnConn = (upd=%d failed=%+v allOK=%v)", len(upd), failed, allOK)
	}
	if sessPeak.Load() > policyPushSessionConcurrency {
		t.Fatalf("session peak concurrency = %d, want <= %d", sessPeak.Load(), policyPushSessionConcurrency)
	}
}

func TestPushPolicyHonoursCancelAndPreservesCompletedState(t *testing.T) {
	t.Run("preserves_completed_clear_and_skips_cancelled_inflight", func(t *testing.T) {
		st := newIsolatedTestStore(t)
		baseCtx := WithStore(context.Background(), st)
		if err := st.MarkPolicyPending(baseCtx, []string{"h-done"}, true, nil); err != nil {
			t.Fatal(err)
		}

		// Total hosts == policyPushHostConcurrency so h-done is guaranteed a slot.
		hosts := make([]Host, 0, policyPushHostConcurrency)
		hosts = append(hosts, Host{Name: "h-done", SSH: "h-done"})
		for i := range policyPushHostConcurrency - 1 {
			hosts = append(hosts, Host{Name: fmt.Sprintf("h-wait-%02d", i), SSH: "wait"})
		}

		cctx, cancel := context.WithCancel(baseCtx)
		defer cancel()

		doneFinished := make(chan struct{})
		waitingEntered := make(chan struct{}, policyPushHostConcurrency)

		origDial := dialHostForPolicy
		t.Cleanup(func() { dialHostForPolicy = origDial })
		dialHostForPolicy = func(ctx context.Context, host Host) (*Conn, error) {
			if host.Name == "h-done" {
				conn := newTestPolicyConn(t, host, func(req proto.Request) proto.Response {
					if req.Op == api.OpLs {
						raw, _ := json.Marshal([]Session{})
						return proto.Response{OK: true, Result: raw}
					}
					return proto.Response{OK: true, Result: json.RawMessage(`{}`)}
				})
				go func() {
					<-conn.done
					close(doneFinished)
				}()
				return conn, nil
			}
			waitingEntered <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}

		go func() {
			<-doneFinished
			for range policyPushHostConcurrency - 1 {
				<-waitingEntered
			}
			cancel()
		}()

		res, err := PushPolicyToHostsWithSettings(cctx, hosts, Settings{}, PolicyScope{Kind: "all"}, false)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("PushPolicyToHostsWithSettings err = %v, want context.Canceled", err)
		}
		if len(res.Unreached) != 0 {
			t.Fatalf("cancelled push reported unreached hosts: %v", res.Unreached)
		}
		pf, err := st.LoadPolicyPending()
		if err != nil {
			t.Fatal(err)
		}
		if len(pf.Hosts) != 0 {
			t.Fatalf("policy-pending.json after cancel = %+v, want h-done cleared and no cancelled hosts marked", pf.Hosts)
		}
	})

	t.Run("does_not_mark_hosts_queued_on_semaphore_pending", func(t *testing.T) {
		st := newIsolatedTestStore(t)
		baseCtx := WithStore(context.Background(), st)
		hosts := make([]Host, policyPushHostConcurrency+2)
		for i := range hosts {
			hosts[i] = Host{Name: fmt.Sprintf("h-q-%02d", i), SSH: "wait"}
		}

		cctx, cancel := context.WithCancel(baseCtx)
		defer cancel()

		entered := make(chan struct{}, len(hosts))
		origDial := dialHostForPolicy
		t.Cleanup(func() { dialHostForPolicy = origDial })
		dialHostForPolicy = func(ctx context.Context, _ Host) (*Conn, error) {
			entered <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}

		go func() {
			for range policyPushHostConcurrency {
				<-entered
			}
			cancel()
		}()

		res, err := PushPolicyToHostsWithSettings(cctx, hosts, Settings{}, PolicyScope{Kind: "all"}, false)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("PushPolicyToHostsWithSettings err = %v, want context.Canceled", err)
		}
		if len(res.Unreached) != 0 {
			t.Fatalf("queued cancelled push reported unreached hosts: %v", res.Unreached)
		}
		pf, err := st.LoadPolicyPending()
		if err != nil {
			t.Fatal(err)
		}
		if len(pf.Hosts) != 0 {
			t.Fatalf("policy-pending.json after queued cancel = %+v, want empty", pf.Hosts)
		}
	})

	t.Run("preserves_pending_marker_on_partial_delivery_when_cancelled", func(t *testing.T) {
		st := newIsolatedTestStore(t)
		baseCtx := WithStore(context.Background(), st)
		cctx, cancel := context.WithCancel(baseCtx)
		defer cancel()

		// Spawn policyPushSessionConcurrency+1 sessions on one host and let the
		// first PolicyReplace RPC that acquires a semaphore slot succeed while all
		// remaining RPCs stay blocked until PushPolicyToHostsWithSettings returns.
		// Choosing the first arriving RPC avoids semaphore starvation when a fixed
		// session ID happens to queue behind policyPushSessionConcurrency blocked
		// siblings; seeing the (policyPushSessionConcurrency+1)th RPC still proves
		// the winner already completed replaceSessionWithRetry, appended to updated,
		// and released its semaphore slot before cancel fires.
		totalSessions := policyPushSessionConcurrency + 1
		sessions := make([]Session, totalSessions)
		for i := range sessions {
			sessions[i] = Session{
				ID:    fmt.Sprintf("abcd234%c", api.SessionIDAlphabet[i]),
				Name:  fmt.Sprintf("sess-%d", i),
				Alive: true,
				State: api.StateWorking,
				Wall:  &api.WallInfo{Level: "process", Driver: "bwrap"},
			}
		}

		var seenReplace atomic.Int32
		var winnerID atomic.Value
		releaseBlocked := make(chan struct{})
		defer close(releaseBlocked)

		origDial := dialHostForPolicy
		t.Cleanup(func() { dialHostForPolicy = origDial })
		dialHostForPolicy = func(_ context.Context, host Host) (*Conn, error) {
			return newTestPolicyConn(t, host, func(req proto.Request) proto.Response {
				if req.Op == api.OpLs {
					raw, _ := json.Marshal(sessions)
					return proto.Response{OK: true, Result: raw}
				}
				var a api.PolicyReplaceArgs
				_ = json.Unmarshal(req.Args, &a)
				n := int(seenReplace.Add(1))
				if n == 1 {
					winnerID.Store(a.ID)
					return proto.Response{OK: true, Result: json.RawMessage(`{"layers_hash":"newhash"}`)}
				}
				if n == totalSessions {
					cancel()
				}
				// Hold the handler until PushPolicyToHostsWithSettings finishes so the
				// remaining in-flight calls fail strictly with context.Canceled rather
				// than racing with a synthetic non-cancel RPC error response.
				<-releaseBlocked
				return proto.Response{OK: false, Error: &proto.Error{Code: "cancelled", Message: "cancelled"}}
			}), nil
		}

		res, err := PushPolicyToHostsWithSettings(cctx, []Host{{Name: "h-partial", SSH: "h-partial"}}, Settings{}, PolicyScope{Kind: "all"}, false)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("PushPolicyToHostsWithSettings err = %v, want context.Canceled", err)
		}
		wantWinner, _ := winnerID.Load().(string)
		if wantWinner == "" || len(res.Updated) != 1 || res.Updated[0].SessionID != wantWinner {
			t.Fatalf("res.Updated = %+v, want [%s]", res.Updated, wantWinner)
		}
		if len(res.Failed) != totalSessions-1 {
			t.Fatalf("len(res.Failed) = %d, want %d", len(res.Failed), totalSessions-1)
		}
		for _, f := range res.Failed {
			if f.Code != "" || !strings.Contains(f.Error, context.Canceled.Error()) {
				t.Fatalf("cancelled session failure = %+v, want context.Canceled without RPC error code", f)
			}
		}
		pf, err := st.LoadPolicyPending()
		if err != nil {
			t.Fatal(err)
		}
		if !pf.Hosts["h-partial"].Layers {
			t.Fatalf("policy-pending.json after partial cancel = %+v, want h-partial marked pending", pf.Hosts)
		}
	})

	t.Run("preserves_pending_marker_on_non_cancel_host_failure_when_other_host_cancels", func(t *testing.T) {
		st := newIsolatedTestStore(t)
		baseCtx := WithStore(context.Background(), st)
		cctx, cancel := context.WithCancel(baseCtx)
		defer cancel()

		failFinished := make(chan struct{})
		waitEntered := make(chan struct{}, 1)
		origDial := dialHostForPolicy
		t.Cleanup(func() { dialHostForPolicy = origDial })
		dialHostForPolicy = func(ctx context.Context, host Host) (*Conn, error) {
			if host.Name == "h-fail" {
				conn := newTestPolicyConn(t, host, func(req proto.Request) proto.Response {
					if req.Op == api.OpLs {
						raw, _ := json.Marshal([]Session{{
							ID:    "bcde2345",
							Name:  "fail-sess",
							Alive: true,
							State: api.StateWorking,
							Wall:  &api.WallInfo{Level: "process", Driver: "bwrap"},
						}})
						return proto.Response{OK: true, Result: raw}
					}
					return proto.Response{OK: false, Error: &proto.Error{Code: "busy", Message: "session busy"}}
				})
				go func() {
					<-conn.done
					close(failFinished)
				}()
				return conn, nil
			}
			waitEntered <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}

		go func() {
			<-failFinished
			<-waitEntered
			cancel()
		}()

		hosts := []Host{{Name: "h-fail", SSH: "h-fail"}, {Name: "h-wait", SSH: "h-wait"}}
		res, err := PushPolicyToHostsWithSettings(cctx, hosts, Settings{}, PolicyScope{Kind: "all"}, false)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("PushPolicyToHostsWithSettings err = %v, want context.Canceled", err)
		}
		if len(res.Unreached) != 0 {
			t.Fatalf("cancelled push reported unreached hosts: %v", res.Unreached)
		}
		pf, err := st.LoadPolicyPending()
		if err != nil {
			t.Fatal(err)
		}
		if !pf.Hosts["h-fail"].Layers {
			t.Fatalf("policy-pending.json = %+v, want h-fail marked pending", pf.Hosts)
		}
		if _, ok := pf.Hosts["h-wait"]; ok {
			t.Fatalf("policy-pending.json = %+v, must not mark cancelled dial h-wait pending", pf.Hosts)
		}
	})
}
