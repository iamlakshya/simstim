package sdk_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/schema"
	"github.com/iamlakshya/simstim/sdk"
)

type mockRPCReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func startMockServer(t *testing.T, handler func(req mockRPCReq, send func(any))) *sdk.Client {
	t.Helper()
	cToSR, cToSW := io.Pipe()
	sToCR, sToCW := io.Pipe()

	var writeMu sync.Mutex
	send := func(v any) {
		raw, err := json.Marshal(v)
		if err != nil {
			return
		}
		writeMu.Lock()
		_, _ = sToCW.Write(append(raw, '\n'))
		writeMu.Unlock()
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = sToCW.Close() }()
		sc := bufio.NewScanner(cToSR)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			var req mockRPCReq
			if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
				continue
			}
			handler(req, send)
		}
	}()

	cl, err := sdk.NewStreamClient(sToCR, cToSW, sdk.StreamOptions{})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}
	t.Cleanup(func() {
		_ = cl.Close()
		<-done
	})
	return cl
}

func TestSDKLeafImportsOnly(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, imp := range parsed.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(p, "/internal/") && !strings.HasSuffix(p, "/internal/brand") {
				t.Errorf("%s imports forbidden internal package %q", file, p)
			}
			for _, bad := range []string{"github.com/spf13/", "charm.land/", "golang.org/x/term"} {
				if strings.HasPrefix(p, bad) {
					t.Errorf("%s imports forbidden UI/CLI package %q", file, p)
				}
			}
		}
	}
}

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

func TestContextCancelSendsCancelRequestAndMultiplexes(t *testing.T) {
	slowStarted := make(chan struct{})
	cancelSeen := make(chan string, 1)

	cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
		switch req.Method {
		case "slow.op":
			close(slowStarted)
		case "fast.op":
			send(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]bool{"fast": true},
			})
		case "$/cancelRequest":
			var p schema.APICancelRequestParams
			_ = json.Unmarshal(req.Params, &p)
			cancelSeen <- strings.TrimSpace(string(p.ID))
		}
	})

	slowCtx, cancel := context.WithCancel(context.Background())
	slowErrCh := make(chan error, 1)
	go func() {
		slowErrCh <- cl.Call(slowCtx, "slow.op", nil, nil)
	}()

	select {
	case <-slowStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("slow.op never reached mock server")
	}

	// Concurrent fast call succeeds while slow call is in flight.
	var fastRes map[string]bool
	if err := cl.Call(context.Background(), "fast.op", nil, &fastRes); err != nil || !fastRes["fast"] {
		t.Fatalf("fast.op while slow.op in flight = (%+v, %v)", fastRes, err)
	}

	cancel()
	select {
	case err := <-slowErrCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled slow.op err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slow.op did not return after ctx cancel")
	}
	select {
	case gotID := <-cancelSeen:
		if gotID == "" {
			t.Fatal("$/cancelRequest had empty id")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server never received $/cancelRequest")
	}
}

func TestWatchEventsImmediateBurstAndOverflow(t *testing.T) {
	t.Run("immediate burst after watch response loses zero events", func(t *testing.T) {
		cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
			if req.Method != "events.watch" {
				return
			}
			send(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": schema.APIEventsWatchResult{V: 1, Following: true, SubscriptionID: "sub-burst"},
			})
			for i := range 10 {
				send(map[string]any{
					"jsonrpc": "2.0", "method": "events.event",
					"params": schema.APIEventNotification{
						V: 1, SubscriptionID: "sub-burst",
						Event: schema.Event{V: 1, Event: "state_changed", Host: "box", Session: fmt.Sprintf("s%d", i)},
					},
				})
			}
		})

		stream, err := cl.WatchEvents(context.Background(), sdk.WatchEventsOptions{
			APIEventsWatchParams: schema.APIEventsWatchParams{Host: "box"},
		})
		if err != nil {
			t.Fatalf("WatchEvents: %v", err)
		}
		for i := range 10 {
			ev, err := stream.Next(context.Background())
			if err != nil {
				t.Fatalf("event %d: %v", i, err)
			}
			want := fmt.Sprintf("s%d", i)
			if ev.Session != want {
				t.Fatalf("event %d session = %q, want %q", i, ev.Session, want)
			}
		}
	})

	t.Run("buffer overflow closes stream without deadlocking other RPCs", func(t *testing.T) {
		cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
			switch req.Method {
			case "events.watch":
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIEventsWatchResult{V: 1, Following: true, SubscriptionID: "sub-full"},
				})
				for i := range 5 {
					send(map[string]any{
						"jsonrpc": "2.0", "method": "events.event",
						"params": schema.APIEventNotification{
							V: 1, SubscriptionID: "sub-full",
							Event: schema.Event{V: 1, Event: "state_changed", Host: "box", Session: fmt.Sprintf("s%d", i)},
						},
					})
				}
			case "api.discover":
				send(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": schema.APIDiscoverResult{V: 1, APILevel: 1, APICompatible: 1},
				})
			}
		})

		ctx := context.Background()
		stream, err := cl.WatchEvents(ctx, sdk.WatchEventsOptions{
			APIEventsWatchParams: schema.APIEventsWatchParams{Host: "box"},
			BufferSize:           2,
		})
		if err != nil {
			t.Fatalf("WatchEvents: %v", err)
		}
		// Other RPCs must continue working even while the slow consumer has not drained stream.
		if _, err := cl.Discover(ctx); err != nil {
			t.Fatalf("Discover during stream overflow failed: %v", err)
		}
		// Drain the 2 buffered events, then Next must report ErrStreamOverflow.
		for range 2 {
			if _, err := stream.Next(ctx); err != nil {
				t.Fatalf("expected buffered event before overflow, got %v", err)
			}
		}
		if _, err := stream.Next(ctx); !errors.Is(err, sdk.ErrStreamOverflow) {
			t.Fatalf("stream.Next after overflow = %v, want ErrStreamOverflow", err)
		}
		if !errors.Is(stream.Err(), sdk.ErrStreamOverflow) {
			t.Fatalf("stream.Err() = %v, want ErrStreamOverflow", stream.Err())
		}
	})
}

func TestBoundedLineLimitAndUnexpectedEOF(t *testing.T) {
	t.Run("oversized inbound line fails bounded", func(t *testing.T) {
		cToSR, cToSW := io.Pipe()
		sToCR, sToCW := io.Pipe()
		go func() {
			defer func() { _ = sToCW.Close() }()
			sc := bufio.NewScanner(cToSR)
			if sc.Scan() {
				_, _ = fmt.Fprintf(sToCW, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"pad\":%q}}\n", strings.Repeat("x", 512))
			}
		}()

		cl, err := sdk.NewStreamClient(sToCR, cToSW, sdk.StreamOptions{MaxLineBytes: 128})
		if err != nil {
			t.Fatalf("NewStreamClient: %v", err)
		}
		defer func() { _ = cl.Close() }()

		_, err = cl.Discover(context.Background())
		if err == nil || !strings.Contains(err.Error(), "exceeded 128 bytes") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("Discover oversized line err = %v, want bounded-size error with Try: hint", err)
		}
	})

	t.Run("unexpected EOF wakes pending call", func(t *testing.T) {
		cToSR, cToSW := io.Pipe()
		sToCR, sToCW := io.Pipe()
		go func() {
			sc := bufio.NewScanner(cToSR)
			_ = sc.Scan()
			_ = sToCW.Close()
		}()

		cl, err := sdk.NewStreamClient(sToCR, cToSW, sdk.StreamOptions{})
		if err != nil {
			t.Fatalf("NewStreamClient: %v", err)
		}
		defer func() { _ = cl.Close() }()

		_, err = cl.Discover(context.Background())
		if err == nil || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("Discover EOF err = %v, want error with Try: hint", err)
		}
	})
}

func TestOpenMissingBinaryAndUnexpectedExitStderr(t *testing.T) {
	_, err := sdk.Open(context.Background(), sdk.Options{Binary: filepath.Join(t.TempDir(), "does-not-exist")})
	if err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("Open missing binary err = %v, want error with Try: hint", err)
	}

	if runtime.GOOS == "windows" {
		return
	}
	var mirrored bytes.Buffer
	cl, err := sdk.Open(context.Background(), sdk.Options{
		Binary: "/bin/sh",
		Args:   []string{"-c", "echo 'boom on stderr' >&2; exit 7", "--"},
		Stderr: &mirrored,
	})
	if err != nil {
		t.Fatalf("Open /bin/sh: %v", err)
	}
	_, callErr := cl.Discover(context.Background())
	if callErr == nil {
		t.Fatal("Discover succeeded despite child exit 7")
	}
	closeErr := cl.Close()
	if closeErr == nil || !strings.Contains(closeErr.Error(), "boom on stderr") || !strings.Contains(closeErr.Error(), "Try:") {
		t.Fatalf("Close err = %v, want child exit error containing stderr tail and Try: hint", closeErr)
	}
	if !strings.Contains(mirrored.String(), "boom on stderr") {
		t.Fatalf("Options.Stderr = %q, want %q", mirrored.String(), "boom on stderr")
	}
}

func TestOpenFastExitingChildNoStdoutPipeRace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh subprocess regression test")
	}
	// Regression test for the cmd.StdoutPipe() vs concurrent cmd.Wait() race:
	// when a child writes a valid JSON-RPC response and exits immediately,
	// readLoop must drain all buffered stdout bytes and never fail with
	// "file already closed".
	const iterations = 150
	for i := range iterations {
		cl, err := sdk.Open(context.Background(), sdk.Options{
			Binary: "/bin/sh",
			Args:   []string{"-c", `read line; printf '{"jsonrpc":"2.0","id":1,"result":{"v":1,"api_level":1,"api_compatible":1}}\n'; exit 0`, "--"},
		})
		if err != nil {
			t.Fatalf("iter %d: Open: %v", i, err)
		}
		disc, err := cl.Discover(context.Background())
		if err != nil {
			_ = cl.Close()
			t.Fatalf("iter %d: Discover failed on fast-exiting child: %v", i, err)
		}
		if disc.APILevel != 1 {
			_ = cl.Close()
			t.Fatalf("iter %d: APILevel = %d, want 1", i, disc.APILevel)
		}
		if err := cl.Close(); err != nil {
			t.Fatalf("iter %d: Close: %v", i, err)
		}
	}

	// Fast-crashing child writing stderr before closing stdout must preserve
	// the stderr diagnostic in the pending RPC error.
	for i := range 25 {
		cl, err := sdk.Open(context.Background(), sdk.Options{
			Binary: "/bin/sh",
			Args:   []string{"-c", `read line; echo 'fast crash detail' >&2; exit 2`, "--"},
		})
		if err != nil {
			t.Fatalf("crash iter %d: Open: %v", i, err)
		}
		_, callErr := cl.Discover(context.Background())
		if callErr == nil || !strings.Contains(callErr.Error(), "fast crash detail") {
			_ = cl.Close()
			t.Fatalf("crash iter %d: Discover err = %v, want stderr diagnostic %q", i, callErr, "fast crash detail")
		}
		_ = cl.Close()
	}
}

func TestEventStreamCloseIdempotent(t *testing.T) {
	var unwatchCalls atomic.Int32
	cl := startMockServer(t, func(req mockRPCReq, send func(any)) {
		switch req.Method {
		case "events.watch":
			send(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": schema.APIEventsWatchResult{
					V:              1,
					Following:      true,
					SubscriptionID: "sub-idem",
				},
			})
		case "events.unwatch":
			unwatchCalls.Add(1)
			send(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": schema.APIEventsUnwatchResult{
					V:              1,
					SubscriptionID: "sub-idem",
					Stopped:        true,
				},
			})
		}
	})

	stream, err := cl.WatchEvents(context.Background(), sdk.WatchEventsOptions{})
	if err != nil {
		t.Fatalf("WatchEvents: %v", err)
	}
	if err := stream.Close(context.Background()); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := stream.Close(context.Background()); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if got := unwatchCalls.Load(); got != 1 {
		t.Fatalf("events.unwatch calls = %d, want 1", got)
	}
}
