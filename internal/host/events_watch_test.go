package host

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

func openBridgeEventsStream(t *testing.T, args api.EventsWatchArgs) (*link.Stream, func()) {
	t.Helper()
	cliConn, srvConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = RunBridge(srvConn, srvConn)
		_ = srvConn.Close()
	}()

	_ = cliConn.SetDeadline(time.Now().Add(5 * time.Second))
	bw := proto.NewWriter(cliConn)
	br := bufio.NewReaderSize(cliConn, 64<<10)
	if err := bw.WriteJSON(proto.THello, proto.Hello{
		Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client",
	}); err != nil {
		t.Fatal(err)
	}
	hf, err := proto.Read(br)
	if err != nil || hf.Type != proto.THello {
		t.Fatalf("read hello: %v %+v", err, hf)
	}
	var srvHello proto.Hello
	if err := json.Unmarshal(hf.Payload, &srvHello); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(srvHello.Features, api.FeatureEvents) {
		t.Fatalf("bridge hello features %v lack %q", srvHello.Features, api.FeatureEvents)
	}

	rawArgs, _ := json.Marshal(args)
	if err := bw.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "events.watch", Args: rawArgs}); err != nil {
		t.Fatal(err)
	}
	rf, err := proto.Read(br)
	if err != nil || rf.Type != proto.TResponse {
		t.Fatalf("read response: %v %+v", err, rf)
	}
	var resp proto.Response
	if err := json.Unmarshal(rf.Payload, &resp); err != nil || !resp.OK {
		t.Fatalf("events.watch response: %+v err=%v", resp, err)
	}
	_ = cliConn.SetDeadline(time.Time{})

	lnk := link.New(&bufferedNetConn{Conn: cliConn, br: br}, link.Guest, link.Options{
		Opener:               link.BridgeOpener(),
		AllowVersionMismatch: true,
		MaxSupervisorStreams: 4,
		MaxGuestStreams:      1,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	st, err := lnk.Accept(ctx)
	cancel()
	if err != nil {
		t.Fatalf("accept events stream: %v", err)
	}
	if st.Kind() != link.KindEvents {
		t.Fatalf("stream kind = %q, want %q", st.Kind(), link.KindEvents)
	}
	cleanup := func() {
		_ = st.Close()
		_ = lnk.Close()
		_ = cliConn.Close()
		<-done
	}
	return st, cleanup
}

type bufferedNetConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedNetConn) Read(p []byte) (int, error) { return c.br.Read(p) }

func TestBridgeEventsWatchHistoryAndLiveLatency(t *testing.T) {
	alertHome(t)

	RecordWatchEvent(api.WatchEvent{Event: api.EventSandboxReady, Session: "sess2345", Name: "alpha"})
	RecordWatchEvent(api.WatchEvent{Event: api.EventNeedsInput, Session: "othr2345", Name: "beta", Detail: "Approve?"})

	// One-shot history filtered by session (with hard read timeout per M0184).
	st, cleanup := openBridgeEventsStream(t, api.EventsWatchArgs{Session: "sess2345", Follow: false})
	type readRes struct {
		data []byte
		err  error
	}
	resCh := make(chan readRes, 1)
	go func() {
		b, err := io.ReadAll(st)
		resCh <- readRes{data: b, err: err}
	}()
	var data []byte
	select {
	case r := <-resCh:
		if r.err != nil {
			cleanup()
			t.Fatal(r.err)
		}
		data = r.data
	case <-time.After(5 * time.Second):
		cleanup()
		t.Fatal("timed out reading events.watch history stream")
	}
	cleanup()
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		t.Fatalf("history filtered lines = %d (%q), want 1", len(lines), string(data))
	}
	var got api.WatchEvent
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil || got.Event != api.EventSandboxReady || got.Session != "sess2345" {
		t.Fatalf("decoded history event = %+v err=%v", got, err)
	}

	// Live --follow latency check: spec 12 requires <= 200 ms at p50.
	st, cleanup = openBridgeEventsStream(t, api.EventsWatchArgs{Session: "sess2345", Follow: true})
	defer cleanup()

	// Give the bridge watcher a brief moment to register its inotify watch.
	time.Sleep(30 * time.Millisecond)

	const samples = 11
	lineCh := make(chan []byte, samples*2)
	scanErrCh := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(st)
		for sc.Scan() {
			lineCh <- append([]byte(nil), sc.Bytes()...)
		}
		scanErrCh <- sc.Err()
	}()
	latencies := make([]time.Duration, 0, samples)
	for i := range samples {
		sentAt := time.Now()
		RecordWatchEvent(api.WatchEvent{
			Event:   api.EventNeedsInput,
			Session: "sess2345",
			Name:    "alpha",
			Detail:  "Question",
		})
		select {
		case raw := <-lineCh:
			latencies = append(latencies, time.Since(sentAt))
			var ev api.WatchEvent
			if err := json.Unmarshal(raw, &ev); err != nil || ev.Event != api.EventNeedsInput {
				t.Fatalf("sample %d: event = %+v err=%v", i, ev, err)
			}
		case err := <-scanErrCh:
			t.Fatalf("sample %d: scanner ended: %v", i, err)
		case <-time.After(3 * time.Second):
			t.Fatalf("sample %d: timed out waiting for live event", i)
		}
		time.Sleep(10 * time.Millisecond)
	}
	slices.Sort(latencies)
	p50 := latencies[len(latencies)/2]
	if p50 > 200*time.Millisecond {
		t.Fatalf("events.watch p50 latency = %v, want <= 200ms (all: %v)", p50, latencies)
	}
}

func TestBridgeEventsWatchRefusedInsideSession(t *testing.T) {
	alertHome(t)
	RecordWatchEvent(api.WatchEvent{Event: api.EventNeedsInput, Session: "secr2345", Name: "other", Detail: "secret prompt"})

	checkRefused := func(t *testing.T) {
		t.Helper()
		cliConn, srvConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = RunBridge(srvConn, srvConn)
			_ = srvConn.Close()
		}()
		defer func() {
			_ = cliConn.Close()
			<-done
		}()

		_ = cliConn.SetDeadline(time.Now().Add(5 * time.Second))
		bw := proto.NewWriter(cliConn)
		br := bufio.NewReaderSize(cliConn, 64<<10)
		if err := bw.WriteJSON(proto.THello, proto.Hello{
			Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "client",
		}); err != nil {
			t.Fatal(err)
		}
		if hf, err := proto.Read(br); err != nil || hf.Type != proto.THello {
			t.Fatalf("read hello: %v %+v", err, hf)
		}
		rawArgs, _ := json.Marshal(api.EventsWatchArgs{Follow: false})
		if err := bw.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "events.watch", Args: rawArgs}); err != nil {
			t.Fatal(err)
		}
		rf, err := proto.Read(br)
		if err != nil || rf.Type != proto.TResponse {
			t.Fatalf("read response: %v %+v", err, rf)
		}
		var resp proto.Response
		if err := json.Unmarshal(rf.Payload, &resp); err != nil {
			t.Fatal(err)
		}
		if resp.OK || resp.Error == nil || resp.Error.Code != "forbidden" {
			t.Fatalf("events.watch inside session = %+v, want OK=false code=forbidden", resp)
		}
	}

	t.Run("inside_session_unit", func(t *testing.T) {
		uid := os.Getuid()
		inside := []byte(fmt.Sprintf("0::/user.slice/user-%d.slice/user@%d.service/%s/%s\n", uid, uid, brand.Slice, UnitName("zzzz2222")))
		oldSelf, oldNS := SelfCgroup, CgroupNamespaces
		SelfCgroup = func() ([]byte, error) { return inside, nil }
		CgroupNamespaces = func() (string, string, error) { return "cgroup:[1]", "cgroup:[1]", nil }
		t.Cleanup(func() { SelfCgroup, CgroupNamespaces = oldSelf, oldNS })
		checkRefused(t)
	})

	t.Run("foreign_cgroup_namespace", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("cgroup namespace check applies on Linux")
		}
		outside := []byte("0::/user.slice/user-1000.slice/session-1.scope\n")
		oldSelf, oldNS := SelfCgroup, CgroupNamespaces
		SelfCgroup = func() ([]byte, error) { return outside, nil }
		CgroupNamespaces = func() (string, string, error) { return "cgroup:[1]", "cgroup:[2]", nil }
		t.Cleanup(func() { SelfCgroup, CgroupNamespaces = oldSelf, oldNS })
		checkRefused(t)
	})
}

func TestHolderEndedEventPreservesOOM(t *testing.T) {
	alertHome(t)
	h := &Holder{id: "oom23456"}
	m := Manifest{
		ID:     "oom23456",
		Name:   "memhog",
		Agent:  AgentInfo{Kind: "codex"},
		Status: Status{State: StateErrored, OOM: true},
	}
	code := 137
	h.recordHolderEndedEvent(m, true, &code, "SIGKILL", true)
	evs, err := ReadWatchEvents(h.id, 10)
	if err != nil {
		t.Fatalf("ReadWatchEvents: %v", err)
	}
	if len(evs) != 0 {
		t.Fatalf("killed holder recorded events = %+v, want none", evs)
	}

	h.recordHolderEndedEvent(m, false, &code, "SIGKILL", true)
	evs, err = ReadWatchEvents(h.id, 10)
	if err != nil {
		t.Fatalf("ReadWatchEvents: %v", err)
	}
	if len(evs) != 1 || evs[0].Event != api.EventEnded || !evs[0].OOM || evs[0].Reason != "oom" || evs[0].State != StateErrored {
		t.Fatalf("OOM ended event = %+v, want ended with OOM=true reason=oom state=errored", evs)
	}
}
