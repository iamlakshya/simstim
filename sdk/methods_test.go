package sdk_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/schema"
	"github.com/iamlakshya/simstim/sdk"
)

func TestAllTypedMethodsAndProgress(t *testing.T) {
	var (
		mu             sync.Mutex
		discoverCount  int
		sawUnwatch     bool
		globalProgress []schema.APIProgressNotification
	)

	cToSR, cToSW := io.Pipe()
	sToCR, sToCW := io.Pipe()
	var writeMu sync.Mutex
	send := func(v any) {
		raw, _ := json.Marshal(v)
		writeMu.Lock()
		_, _ = sToCW.Write(append(raw, '\n'))
		writeMu.Unlock()
	}

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		defer func() { _ = sToCW.Close() }()
		sc := bufio.NewScanner(cToSR)
		for sc.Scan() {
			var req mockRPCReq
			if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
				continue
			}
			switch req.Method {
			case "api.discover":
				mu.Lock()
				discoverCount++
				mu.Unlock()
				send(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": schema.APIDiscoverResult{
						V: 1, Version: "0.2.0", Protocol: "1.0", APILevel: 1, APICompatible: 1, Experimental: true,
						Methods: []schema.APIDiscoverMethod{
							{Name: "api.discover", Kind: "read", Tier: schema.TierExperimental, Experimental: true},
							{Name: "sessions.start", Kind: "mutate", Tier: schema.TierExperimental, Experimental: true},
						},
						Schemas: map[string]int{"session": 1},
					},
				})
			case "hosts.list":
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIHostListResult{V: 1, Hosts: []schema.Host{{V: 1, Name: "box", SSH: "box"}}},
				})
			case "hosts.remove":
				var p schema.APIHostRemoveParams
				_ = json.Unmarshal(req.Params, &p)
				send(map[string]any{
					"jsonrpc": "2.0", "method": "api.progress",
					"params": schema.APIProgressNotification{V: 1, RequestID: req.ID, ID: "host.rm", State: "running", Message: "removing " + p.Host},
				})
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.HostRmResult{V: 1, Host: p.Host, Action: "forgot"},
				})
			case "sessions.list":
				var p schema.APISessionListParams
				_ = json.Unmarshal(req.Params, &p)
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APISessionListResult{V: 1, Hosts: []schema.HostSessions{{V: 1, Host: p.Host, Sessions: []schema.SessionEntry{{ID: "s1", Name: "s1", Alive: true}}}}},
				})
			case "sessions.show":
				var p schema.APISessionAddressParams
				_ = json.Unmarshal(req.Params, &p)
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.Session{V: 1, Address: p.Session, Host: "box", ID: "s1", Alive: true, Cols: 80, Rows: 24},
				})
			case "sessions.peek":
				var p schema.APISessionPeekParams
				_ = json.Unmarshal(req.Params, &p)
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APISessionPeekResult{V: 1, Address: p.Session, Host: "box", ID: "s1", Cols: 80, Rows: 24, Lines: []string{"$ ready"}, Untrusted: true},
				})
			case "sessions.start":
				var p schema.APISessionStartParams
				_ = json.Unmarshal(req.Params, &p)
				send(map[string]any{
					"jsonrpc": "2.0", "method": "api.progress",
					"params": schema.APIProgressNotification{V: 1, RequestID: req.ID, ID: "session.start", State: "done", Message: "started " + p.Agent},
				})
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.Session{V: 1, Address: p.Host + "/s2", Host: p.Host, ID: "s2", Agent: p.Agent, Alive: true, Cols: 100, Rows: 30},
				})
			case "sessions.send":
				var p schema.APISessionSendParams
				_ = json.Unmarshal(req.Params, &p)
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.Session{V: 1, Address: p.Session, Host: "box", ID: "s2", State: p.Wait, Alive: true, Cols: 80, Rows: 24},
				})
			case "sessions.stop":
				var p schema.APISessionAddressParams
				_ = json.Unmarshal(req.Params, &p)
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.Session{V: 1, Address: p.Session, Host: "box", ID: "s2", State: "stopped", Alive: false, Cols: 80, Rows: 24},
				})
			case "events.watch":
				var p schema.APIEventsWatchParams
				_ = json.Unmarshal(req.Params, &p)
				if !p.Follow {
					send(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": schema.APIEventsWatchResult{V: 1, Following: false, Events: []schema.Event{{V: 1, Event: "started", Host: "box", Session: "s2"}}},
					})
					continue
				}
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIEventsWatchResult{V: 1, Following: true, SubscriptionID: "sub-9"},
				})
				send(map[string]any{
					"jsonrpc": "2.0", "method": "events.event",
					"params": schema.APIEventNotification{V: 1, SubscriptionID: "sub-9", Event: schema.Event{V: 1, Event: "state_changed", Host: "box", Session: "s2", State: "idle"}},
				})
			case "events.unwatch":
				var p schema.APIEventsUnwatchParams
				_ = json.Unmarshal(req.Params, &p)
				mu.Lock()
				sawUnwatch = p.SubscriptionID == "sub-9"
				mu.Unlock()
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIEventsUnwatchResult{V: 1, SubscriptionID: p.SubscriptionID, Stopped: true},
				})
			case "custom.ping":
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": map[string]string{"pong": "ok"},
				})
			}
		}
	}()

	cl, err := sdk.NewStreamClient(sToCR, cToSW, sdk.StreamOptions{
		OnProgress: func(p schema.APIProgressNotification) {
			mu.Lock()
			globalProgress = append(globalProgress, p)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}
	t.Cleanup(func() {
		_ = cl.Close()
		<-serverDone
	})

	ctx := context.Background()

	// Discover + HasMethod caching.
	disc, err := cl.Discover(ctx)
	if err != nil || disc.APILevel != 1 {
		t.Fatalf("Discover = (%+v, %v), want api_level=1", disc, err)
	}
	ok, err := cl.HasMethod(ctx, "sessions.start")
	if err != nil || !ok {
		t.Fatalf("HasMethod(sessions.start) = (%v, %v), want true", ok, err)
	}
	ok, err = cl.HasMethod(ctx, "sessions.missing")
	if err != nil || ok {
		t.Fatalf("HasMethod(sessions.missing) = (%v, %v), want false", ok, err)
	}
	mu.Lock()
	if discoverCount != 1 {
		t.Fatalf("Discover RPC count = %d, want 1 (HasMethod should use cache)", discoverCount)
	}
	mu.Unlock()

	hosts, err := cl.ListHosts(ctx)
	if err != nil || len(hosts.Hosts) != 1 || hosts.Hosts[0].Name != "box" {
		t.Fatalf("ListHosts = (%+v, %v)", hosts, err)
	}

	var rmSteps []string
	rmRes, err := cl.RemoveHost(ctx, sdk.RemoveHostOptions{
		APIHostRemoveParams: schema.APIHostRemoveParams{Host: "box"},
		OnProgress: func(p schema.APIProgressNotification) {
			rmSteps = append(rmSteps, p.ID+":"+p.Message)
		},
	})
	if err != nil || rmRes.Action != "forgot" || len(rmSteps) != 1 || rmSteps[0] != "host.rm:removing box" {
		t.Fatalf("RemoveHost = (%+v, %v) steps=%v", rmRes, err, rmSteps)
	}

	listRes, err := cl.ListSessions(ctx, sdk.ListSessionsOptions{Host: "box"})
	if err != nil || len(listRes.Hosts) != 1 || listRes.Hosts[0].Host != "box" {
		t.Fatalf("ListSessions = (%+v, %v)", listRes, err)
	}

	showRes, err := cl.ShowSession(ctx, sdk.ShowSessionOptions{Session: "box/s1"})
	if err != nil || showRes.Address != "box/s1" {
		t.Fatalf("ShowSession = (%+v, %v)", showRes, err)
	}

	peekRes, err := cl.PeekSession(ctx, sdk.PeekSessionOptions{Session: "box/s1", MaxBytes: 4096})
	if err != nil || !peekRes.Untrusted || len(peekRes.Lines) != 1 || peekRes.Lines[0] != "$ ready" {
		t.Fatalf("PeekSession = (%+v, %v)", peekRes, err)
	}

	var startSteps []string
	setupRun := true
	startRes, err := cl.StartSession(ctx, sdk.StartSessionOptions{
		APISessionStartParams: schema.APISessionStartParams{
			Host:        "box",
			Agent:       "shell",
			SetupScript: &setupRun,
			Cols:        100,
			Rows:        30,
		},
		OnProgress: func(p schema.APIProgressNotification) {
			startSteps = append(startSteps, p.State+":"+p.Message)
		},
	})
	if err != nil || startRes.ID != "s2" || len(startSteps) != 1 || startSteps[0] != "done:started shell" {
		t.Fatalf("StartSession = (%+v, %v) steps=%v", startRes, err, startSteps)
	}

	sendRes, err := cl.SendSession(ctx, sdk.SendSessionOptions{Session: "box/s2", Text: "echo hi", Wait: "idle", Timeout: "5s"})
	if err != nil || sendRes.State != "idle" {
		t.Fatalf("SendSession = (%+v, %v)", sendRes, err)
	}

	stopRes, err := cl.StopSession(ctx, sdk.StopSessionOptions{Session: "box/s2"})
	if err != nil || stopRes.State != "stopped" || stopRes.Alive {
		t.Fatalf("StopSession = (%+v, %v)", stopRes, err)
	}

	snapRes, err := cl.ListEvents(ctx, sdk.ListEventsOptions{Host: "box", Limit: 10})
	if err != nil || snapRes.Following || len(snapRes.Events) != 1 {
		t.Fatalf("ListEvents = (%+v, %v)", snapRes, err)
	}

	stream, err := cl.WatchEvents(ctx, sdk.WatchEventsOptions{
		APIEventsWatchParams: schema.APIEventsWatchParams{Host: "box"},
	})
	if err != nil || stream.SubscriptionID() != "sub-9" {
		t.Fatalf("WatchEvents = (%v, %v)", stream, err)
	}
	ev, err := stream.Next(ctx)
	if err != nil || ev.Event != "state_changed" || ev.State != "idle" {
		t.Fatalf("stream.Next = (%+v, %v)", ev, err)
	}
	if err := stream.Close(ctx); err != nil {
		t.Fatalf("stream.Close: %v", err)
	}
	if _, err := stream.Next(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("stream.Next after Close = %v, want io.EOF", err)
	}
	mu.Lock()
	if !sawUnwatch {
		t.Fatal("stream.Close did not send events.unwatch for sub-9")
	}
	if len(globalProgress) != 2 {
		t.Fatalf("globalProgress count = %d, want 2", len(globalProgress))
	}
	mu.Unlock()

	var rawOut map[string]string
	if err := cl.Call(ctx, "custom.ping", map[string]string{"x": "1"}, &rawOut); err != nil || rawOut["pong"] != "ok" {
		t.Fatalf("Call(custom.ping) = (%+v, %v)", rawOut, err)
	}
}

func TestForwardCompatUnknownFieldsIgnored(t *testing.T) {
	cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
		// Emit an unknown notification method before replying.
		send(map[string]any{
			"jsonrpc": "2.0",
			"method":  "future.notice",
			"params":  map[string]any{"v": 99, "extra": true},
		})
		send(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": map[string]any{
				"v":            1,
				"address":      "box/abc",
				"host":         "box",
				"id":           "abc",
				"alive":        true,
				"cols":         80,
				"rows":         24,
				"future_field": map[string]any{"nested": 123},
			},
		})
	})

	sess, err := cl.ShowSession(context.Background(), sdk.ShowSessionOptions{Session: "box/abc"})
	if err != nil {
		t.Fatalf("ShowSession failed on unknown extra field: %v", err)
	}
	if sess.Address != "box/abc" || !sess.Alive {
		t.Fatalf("unexpected session: %+v", sess)
	}
}

func TestRPCErrorsAndNeedsAnswer(t *testing.T) {
	cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
		switch req.Method {
		case "hosts.remove":
			naRaw, _ := json.Marshal(schema.NeedsAnswerData{
				QuestionID: "host.rm.destroy",
				Command:    "host rm",
				Field:      "confirm",
				Flag:       "--confirm",
				AnswerKind: "string",
				Target:     "my-vps",
			})
			send(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"error": map[string]any{
					"code":    sdk.CodeDomainError,
					"message": "host rm needs the host's name to delete my-vps, and input is off",
					"data": schema.Error{
						Code:    "needs_answer",
						Kind:    "needs_answer",
						Message: "host rm needs the host's name to delete my-vps, and input is off",
						Try:     "pass confirm=\"my-vps\"",
						Exit:    4,
						Data:    naRaw,
					},
				},
			})
		case "unknown.op":
			send(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"error": map[string]any{
					"code":    sdk.CodeMethodNotFound,
					"message": `unknown method "unknown.op"`,
				},
			})
		}
	})

	ctx := context.Background()
	_, err := cl.RemoveHost(ctx, sdk.RemoveHostOptions{
		APIHostRemoveParams: schema.APIHostRemoveParams{Host: "my-vps", Destroy: true},
	})
	re, ok := sdk.AsRPCError(err)
	if !ok {
		t.Fatalf("RemoveHost err = %T (%v), want *sdk.RPCError", err, err)
	}
	if re.Code != sdk.CodeDomainError || !re.IsNeedsAnswer() || re.ExitCode() != 4 || re.ErrorCode() != "needs_answer" || re.Kind() != "needs_answer" {
		t.Fatalf("unexpected RPCError: %+v", re)
	}
	if !strings.Contains(re.Error(), "Try:") {
		t.Fatalf("RPCError.Error() = %q, missing Try: hint", re.Error())
	}
	na, ok := re.NeedsAnswer()
	if !ok || na.Field != "confirm" || na.Flag != "--confirm" || na.Target != "my-vps" {
		t.Fatalf("NeedsAnswer() = (%+v, %v), want field=confirm target=my-vps", na, ok)
	}

	err = cl.Call(ctx, "unknown.op", nil, nil)
	re, ok = sdk.AsRPCError(err)
	if !ok || re.Code != sdk.CodeMethodNotFound || re.IsNeedsAnswer() {
		t.Fatalf("unknown.op err = %+v, want -32601 protocol error", err)
	}
	if !strings.Contains(re.Error(), "Try:") {
		t.Fatalf("protocol RPCError.Error() = %q, missing Try: hint", re.Error())
	}
}

func TestOnProgressReentrantRPCAndClose(t *testing.T) {
	t.Run("reentrant_rpc_inside_on_progress", func(t *testing.T) {
		cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
			switch req.Method {
			case "hosts.remove":
				send(map[string]any{
					"jsonrpc": "2.0", "method": "api.progress",
					"params": schema.APIProgressNotification{V: 1, RequestID: req.ID, ID: "step.1", State: "running"},
				})
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.HostRmResult{V: 1, Host: "box", Action: "forgot"},
				})
			case "hosts.list":
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIHostListResult{V: 1, Hosts: []schema.Host{{V: 1, Name: "box"}}},
				})
			}
		})

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var nestedHosts int
		var nestedErr error
		_, err := cl.RemoveHost(ctx, sdk.RemoveHostOptions{
			APIHostRemoveParams: schema.APIHostRemoveParams{Host: "box"},
			OnProgress: func(schema.APIProgressNotification) {
				res, err := cl.ListHosts(ctx)
				nestedErr = err
				nestedHosts = len(res.Hosts)
			},
		})
		if err != nil {
			t.Fatalf("RemoveHost: %v", err)
		}
		if nestedErr != nil || nestedHosts != 1 {
			t.Fatalf("reentrant ListHosts = (%d, %v), want (1, nil)", nestedHosts, nestedErr)
		}
	})

	t.Run("reentrant_close_inside_on_progress", func(t *testing.T) {
		cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
			if req.Method != "hosts.remove" {
				return
			}
			send(map[string]any{
				"jsonrpc": "2.0", "method": "api.progress",
				"params": schema.APIProgressNotification{V: 1, RequestID: req.ID, ID: "step.1", State: "running"},
			})
		})

		done := make(chan error, 1)
		go func() {
			_, err := cl.RemoveHost(context.Background(), sdk.RemoveHostOptions{
				APIHostRemoveParams: schema.APIHostRemoveParams{Host: "box"},
				OnProgress: func(schema.APIProgressNotification) {
					_ = cl.Close()
				},
			})
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, sdk.ErrClosed) {
				t.Fatalf("RemoveHost after reentrant Close = %v, want ErrClosed", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("reentrant Close inside OnProgress deadlocked")
		}
	})
}
