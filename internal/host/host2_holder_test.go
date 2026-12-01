package host

import (
	"bufio"
	"bytes"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/ring"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

func newTestHolderForHost2(t *testing.T, id string) *Holder {
	t.Helper()
	return &Holder{
		id:      id,
		log:     slog.New(slog.DiscardHandler),
		ring:    ring.New(64 << 10),
		clients: map[*hclient]struct{}{},
		m: &Manifest{
			Schema: 1,
			ID:     id,
			Name:   "sess-" + id,
			Agent:  AgentInfo{Kind: "claude"},
			Status: Status{State: StateWorking, Since: time.Now().UTC()},
		},
		exitedCh: make(chan struct{}),
		readDone: make(chan struct{}),
		life: holderLifecycle{
			stopCh: make(chan stopReq, 1),
			doneCh: make(chan struct{}),
		},
	}
}

func dialProtoHello(t *testing.T, conn net.Conn, role string) (*bufio.Reader, *proto.Writer) {
	t.Helper()
	w := proto.NewWriter(conn)
	r := bufio.NewReaderSize(conn, 64<<10)
	if err := w.WriteJSON(proto.THello, proto.Hello{
		Magic:    proto.Magic,
		Protocol: version.Protocol,
		Version:  version.Version,
		Role:     role,
	}); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	f, err := proto.Read(r)
	if err != nil {
		t.Fatalf("read hello reply: %v", err)
	}
	if f.Type != proto.THello {
		t.Fatalf("hello reply type = %v, want THello (%s)", f.Type, string(f.Payload))
	}
	return r, w
}

func TestHost2PlaceGuestAgentInCgroupChecksErrors(t *testing.T) {
	if err := placeGuestAgentInCgroup(12345, nil); err != nil {
		t.Fatalf("nil guestConfig returned error: %v", err)
	}
	if err := placeGuestAgentInCgroup(12345, &guestConfig{}); err != nil {
		t.Fatalf("empty agentCgroup returned error: %v", err)
	}
	if runtime.GOOS != "linux" {
		t.Skip("Linux cgroup placement test")
	}
	missing := filepath.Join(t.TempDir(), "missing-cgroup")
	if err := placeGuestAgentInCgroup(12345, &guestConfig{agentCgroup: missing}); err == nil {
		t.Fatal("placeGuestAgentInCgroup succeeded for missing cgroup directory, want error")
	}
	okDir := t.TempDir()
	procsPath := filepath.Join(okDir, "cgroup.procs")
	if err := os.WriteFile(procsPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := placeGuestAgentInCgroup(4242, &guestConfig{agentCgroup: okDir}); err != nil {
		t.Fatalf("placeGuestAgentInCgroup valid dir: %v", err)
	}
	got, err := os.ReadFile(procsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(got)) != "4242" {
		t.Fatalf("cgroup.procs = %q, want %q", string(got), "4242")
	}
}

func TestHost2HolderReattachSingleWriterOrder(t *testing.T) {
	h := newTestHolderForHost2(t, "reatt234")
	server, client := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.serve(server, false)
	}()

	r, w := dialProtoHello(t, client, "client")

	// First attach, detach, second attach, and back-to-back attach without detach.
	for attempt := range 3 {
		if err := w.WriteJSON(proto.TAttach, proto.Attach{Cols: 80, Rows: 24, LastOffset: -1}); err != nil {
			t.Fatalf("attach %d: %v", attempt, err)
		}
		f, err := proto.Read(r)
		if err != nil {
			t.Fatalf("read attached %d: %v", attempt, err)
		}
		if f.Type != proto.TAttached {
			t.Fatalf("attempt %d frame = %v, want TAttached", attempt, f.Type)
		}
		if attempt == 0 {
			if err := w.Write(proto.TDetach, nil); err != nil {
				t.Fatalf("detach: %v", err)
			}
		}
	}

	// Stream ordered chunks; with a single writeLoop every byte arrives in strict order.
	const chunks = 40
	var want bytes.Buffer
	go func() {
		for i := range chunks {
			msg := []byte(strings.Repeat("x", 16) + string(rune('A'+(i%26))) + "\n")
			h.output(msg)
		}
	}()
	for i := range chunks {
		want.WriteString(strings.Repeat("x", 16) + string(rune('A'+(i%26))) + "\n")
	}

	var got bytes.Buffer
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	for got.Len() < want.Len() {
		f, err := proto.Read(r)
		if err != nil {
			t.Fatalf("read output (got %d/%d bytes): %v", got.Len(), want.Len(), err)
		}
		if f.Type != proto.TOutput {
			continue
		}
		_, data, err := proto.DecodeOutput(f.Payload)
		if err != nil {
			t.Fatalf("invalid output frame: %v", err)
		}
		got.Write(data)
	}
	if !bytes.Equal(got.Bytes(), want.Bytes()) {
		t.Fatalf("output order mismatch:\ngot:  %q\nwant: %q", got.String(), want.String())
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("serve did not exit after client closed")
	}
}

func TestHost2HolderHelloTimeoutAndConnCapAndShutdown(t *testing.T) {
	t.Run("hello_timeout", func(t *testing.T) {
		oldTimeout := holderHelloTimeout
		holderHelloTimeout = 80 * time.Millisecond
		t.Cleanup(func() { holderHelloTimeout = oldTimeout })

		dir := testhome.TempDir(t, "h2hello")
		sock := filepath.Join(dir, "s.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		h := newTestHolderForHost2(t, "helo2345")
		h.ln = ln
		go h.acceptLoop(ln, false)
		defer h.closeSockets()

		idle, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer idle.Close()
		_ = idle.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1)
		if _, err := idle.Read(buf); err == nil {
			t.Fatal("idle unauthenticated connection stayed open past hello timeout")
		}
	})

	t.Run("conn_cap_and_shutdown", func(t *testing.T) {
		oldTimeout, oldMax := holderHelloTimeout, maxHolderConns
		holderHelloTimeout = 5 * time.Second
		maxHolderConns = 2
		t.Cleanup(func() {
			holderHelloTimeout = oldTimeout
			maxHolderConns = oldMax
		})

		dir := testhome.TempDir(t, "h2conn")
		sock := filepath.Join(dir, "s.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}

		h := newTestHolderForHost2(t, "conn2345")
		h.ln = ln
		go h.acceptLoop(ln, false)

		c1, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c1.Close()
		c2, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c2.Close()

		// Wait until both connections are registered.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			h.conns.mu.Lock()
			n := len(h.conns.active)
			h.conns.mu.Unlock()
			if n == 2 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		c3, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c3.Close()
		_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1)
		if _, err := c3.Read(buf); err == nil {
			t.Fatal("connection beyond maxHolderConns was not rejected")
		}

		closed := make(chan struct{})
		go func() {
			h.closeSockets()
			close(closed)
		}()
		select {
		case <-closed:
		case <-time.After(3 * time.Second):
			t.Fatal("closeSockets hung with unauthenticated connections open")
		}
	})
}

func TestHost2HolderStopIdempotentAndJoinsTick(t *testing.T) {
	home := testhome.TempDir(t, "h2stop")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	oldTick := HolderTickInterval
	HolderTickInterval = 10 * time.Millisecond
	t.Cleanup(func() { HolderTickInterval = oldTick })

	h := newTestHolderForHost2(t, "stop2345")
	if err := h.m.Save(); err != nil {
		t.Fatal(err)
	}
	if err := h.listen(); err != nil {
		t.Fatal(err)
	}
	go h.acceptLoop(h.ln, false)
	go h.acceptLoop(h.hookLn, true)
	h.life.tickDone = make(chan struct{})
	go h.tick()

	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			h.stop("stopped in test", n%2 == 1)
		}(i)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("concurrent h.stop calls did not complete")
	}
	select {
	case <-h.life.tickDone:
	default:
		t.Fatal("tick goroutine was not joined by stop")
	}
	loaded, err := LoadManifest(h.id)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if loaded.Status.Reason != "stopped in test" {
		t.Fatalf("saved reason = %q, want %q", loaded.Status.Reason, "stopped in test")
	}
}

func TestHost2HolderSaveDoesNotRegressExitedState(t *testing.T) {
	home := testhome.TempDir(t, "h2save")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	h := newTestHolderForHost2(t, "save2345")
	stale := *h.m
	stale.Status = Status{State: StateWorking, Since: time.Now().UTC()}

	code := 0
	h.m.Status = Status{State: StateExited, Since: time.Now().UTC(), ExitCode: &code, Source: "process"}
	h.exited = true
	if err := h.save(h.m, false); err != nil {
		t.Fatalf("save exited: %v", err)
	}
	// A delayed tick snapshot carrying StateWorking must not overwrite StateExited.
	if err := h.save(&stale, false); err != nil {
		t.Fatalf("save stale: %v", err)
	}
	loaded, err := LoadManifest(h.id)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if loaded.Status.State != StateExited {
		t.Fatalf("manifest state regressed to %q, want %q", loaded.Status.State, StateExited)
	}
}

func TestHost2HolderStepAndSetupDoNotHoldMuDuringEventsLock(t *testing.T) {
	home := testhome.TempDir(t, "h2evlock")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	if err := paths.EnsurePrivateDir(filepath.Dir(paths.EventsLock())); err != nil {
		t.Fatal(err)
	}
	lf, err := os.OpenFile(paths.EventsLock(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := unix.Flock(int(lf.Fd()), unix.LOCK_EX); err != nil {
		t.Fatalf("flock EventsLock: %v", err)
	}
	unlocked := false
	defer func() {
		if !unlocked {
			_ = unix.Flock(int(lf.Fd()), unix.LOCK_UN)
		}
	}()

	h := newTestHolderForHost2(t, "lock2345")
	h.m.Status = Status{State: StateWorking, Since: time.Now().UTC()}
	h.hookSeen = true
	h.hookBusy = false // causes step() -> updateStatus() to transition working -> idle

	stepDone := make(chan struct{})
	go func() {
		defer close(stepDone)
		h.step()
	}()

	// Wait briefly so step() reaches RecordWatchEvent (blocked on EventsLock).
	time.Sleep(40 * time.Millisecond)

	// h.mu must NOT be held while RecordWatchEvent waits on EventsLock.
	muOK := make(chan string, 1)
	go func() {
		h.mu.Lock()
		st := h.m.Status.State
		h.mu.Unlock()
		muOK <- st
	}()
	select {
	case st := <-muOK:
		if st == "" {
			t.Fatal("unexpected empty holder status")
		}
	case <-time.After(time.Second):
		t.Fatal("h.mu remained locked while RecordWatchEvent waited on EventsLock")
	}

	_ = unix.Flock(int(lf.Fd()), unix.LOCK_UN)
	unlocked = true
	select {
	case <-stepDone:
	case <-time.After(3 * time.Second):
		t.Fatal("step() did not finish after releasing EventsLock")
	}

	evs, err := ReadWatchEvents(h.id, 10)
	if err != nil {
		t.Fatalf("ReadWatchEvents: %v", err)
	}
	if len(evs) == 0 || evs[0].Event != api.EventStateChanged {
		t.Fatalf("watch events = %+v, want state_changed", evs)
	}
}

func TestHost2HolderSlowClientDroppedOnce(t *testing.T) {
	var logBuf bytes.Buffer
	h := newTestHolderForHost2(t, "slow2345")
	h.log = slog.New(slog.NewTextHandler(&logBuf, nil))

	server, client := net.Pipe()
	defer client.Close()
	c := &hclient{
		conn:     server,
		w:        proto.NewWriter(server),
		out:      make(chan outFrame, 1),
		attached: true,
		done:     make(chan struct{}),
	}
	c.out <- outFrame{t: proto.TOutput, p: []byte("full")}
	h.clients[c] = struct{}{}
	h.leader = c

	for range 10 {
		h.output([]byte("burst"))
	}
	h.mu.Lock()
	_, present := h.clients[c]
	attached := c.attached
	leader := h.leader
	h.mu.Unlock()
	if present || attached || leader != nil {
		t.Fatalf("slow client still tracked: present=%v attached=%v leader=%v", present, attached, leader)
	}
	if got := strings.Count(logBuf.String(), "client too slow, dropping it"); got != 1 {
		t.Fatalf("slow-client warning count = %d, want 1", got)
	}
}

func TestHost2HolderOOMTasksBoundedAndTracePinned(t *testing.T) {
	h := newTestHolderForHost2(t, "oomt2345")
	block := make(chan struct{})
	var running, peak atomic.Int32
	for range maxOOMSnapshots * 3 {
		h.startOOMTask(func() {
			cur := running.Add(1)
			for {
				p := peak.Load()
				if cur <= p || peak.CompareAndSwap(p, cur) {
					break
				}
			}
			<-block
			running.Add(-1)
		})
	}
	deadline := time.Now().Add(2 * time.Second)
	for running.Load() < maxOOMSnapshots && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if p := peak.Load(); p > maxOOMSnapshots {
		t.Fatalf("peak concurrent OOM tasks = %d, want <= %d", p, maxOOMSnapshots)
	}
	waitDone := make(chan struct{})
	go func() {
		h.waitOOMSnapshots()
		close(waitDone)
	}()
	close(block)
	select {
	case <-waitDone:
	case <-time.After(3 * time.Second):
		t.Fatal("waitOOMSnapshots did not return after tasks finished")
	}

	// Stopped trace must ignore addTraceRecord without touching tr.f.
	stopped := &holderTrace{}
	stopped.stopped.Store(true)
	addTraceRecord(stopped, diag.Record{Cat: diag.CatMemory, Ev: "oom"})
}

func TestHost2HolderGuestEventsBackpressureAndClose(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()

	// Fill the pipe buffer completely using a short write deadline so pw stays
	// registered with Go's netpoller (without calling pw.Fd()).
	chunk := bytes.Repeat([]byte("A"), 4096)
	for {
		_ = pw.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
		if _, err := pw.Write(chunk); err != nil {
			break
		}
	}
	_ = pw.SetWriteDeadline(time.Time{})

	g := &guestConfig{events: pw}
	h := newTestHolderForHost2(t, "gevt2345")
	h.guest = g

	start := time.Now()
	for range guestEventQueue + 50 {
		h.emitGuest(GuestEvent{Type: "status", State: StateWorking})
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("emitGuest blocked for %v on stalled pipe", elapsed)
	}

	closeStart := time.Now()
	h.closeGuestEvents()
	if elapsed := time.Since(closeStart); elapsed > 2*time.Second {
		t.Fatalf("closeGuestEvents took %v on stalled pipe, want bounded shutdown", elapsed)
	}
}

func TestHost2HolderRequestHintsAndJSONValidation(t *testing.T) {
	h := newTestHolderForHost2(t, "reqh2345")
	h.exited = true

	// 1. Incompatible protocol hello returns a proto.Error with a Hint.
	sProto, cProto := net.Pipe()
	doneProto := make(chan struct{})
	go func() {
		defer close(doneProto)
		h.serve(sProto, false)
	}()
	pw := proto.NewWriter(cProto)
	pr := bufio.NewReader(cProto)
	_ = pw.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: "999", Version: "0.0", Role: "client"})
	f, err := proto.Read(pr)
	if err != nil || f.Type != proto.TError {
		t.Fatalf("incompatible hello frame = %v err=%v, want TError", f.Type, err)
	}
	var perr proto.Error
	if err := json.Unmarshal(f.Payload, &perr); err != nil {
		t.Fatal(err)
	}
	if perr.Code != "protocol" || strings.TrimSpace(perr.Hint) == "" {
		t.Fatalf("protocol error = %+v, want code=protocol and non-empty hint", perr)
	}
	_ = cProto.Close()
	<-doneProto

	// 2. Session-socket requests with bad JSON, bad name, unknown op, and exited send.
	sSess, cSess := net.Pipe()
	doneSess := make(chan struct{})
	go func() {
		defer close(doneSess)
		h.serve(sSess, false)
	}()
	r, w := dialProtoHello(t, cSess, "client")
	cases := []struct {
		name string
		req  proto.Request
		code string
	}{
		{"bad_peek_json", proto.Request{ID: 1, Op: api.OpPeek, Args: json.RawMessage(`{"bytes":"nope"}`)}, "bad_request"},
		{"bad_name", proto.Request{ID: 2, Op: api.OpRename, Args: json.RawMessage(`{"name":"abcd2345"}`)}, "bad_name"},
		{"unknown_op", proto.Request{ID: 3, Op: "no_such_op"}, "unknown_op"},
		{"bad_send_json", proto.Request{ID: 4, Op: api.OpSend, Args: json.RawMessage(`"not-an-object"`)}, "bad_request"},
		{"exited_send", proto.Request{ID: 5, Op: api.OpSend, Args: json.RawMessage(`{"text":"hi"}`)}, "exited"},
	}
	for _, tc := range cases {
		if err := w.WriteJSON(proto.TRequest, tc.req); err != nil {
			t.Fatalf("%s write: %v", tc.name, err)
		}
		rf, err := proto.Read(r)
		if err != nil || rf.Type != proto.TResponse {
			t.Fatalf("%s read: type=%v err=%v", tc.name, rf.Type, err)
		}
		var resp proto.Response
		if err := json.Unmarshal(rf.Payload, &resp); err != nil {
			t.Fatalf("%s decode: %v", tc.name, err)
		}
		if resp.OK || resp.Error == nil {
			t.Fatalf("%s expected error, got %+v", tc.name, resp)
		}
		if resp.Error.Code != tc.code {
			t.Errorf("%s code = %q, want %q", tc.name, resp.Error.Code, tc.code)
		}
		if strings.TrimSpace(resp.Error.Hint) == "" {
			t.Errorf("%s returned empty Hint: %+v", tc.name, resp.Error)
		}
	}
	_ = cSess.Close()
	<-doneSess

	// 3. Hook socket rejects invalid hook JSON with bad_request + Hint.
	sHook, cHook := net.Pipe()
	doneHook := make(chan struct{})
	go func() {
		defer close(doneHook)
		h.serve(sHook, true)
	}()
	hr, hw := dialProtoHello(t, cHook, roleHook)
	if err := hw.WriteJSON(proto.TRequest, proto.Request{ID: 9, Op: "hook", Args: json.RawMessage(`"not-an-object"`)}); err != nil {
		t.Fatal(err)
	}
	hf, err := proto.Read(hr)
	if err != nil || hf.Type != proto.TResponse {
		t.Fatalf("hook bad json frame=%v err=%v", hf.Type, err)
	}
	var hresp proto.Response
	if err := json.Unmarshal(hf.Payload, &hresp); err != nil {
		t.Fatal(err)
	}
	if hresp.OK || hresp.Error == nil || hresp.Error.Code != "bad_request" || strings.TrimSpace(hresp.Error.Hint) == "" {
		t.Fatalf("hook bad json response = %+v, want bad_request with Hint", hresp)
	}
	_ = cHook.Close()
	<-doneHook
}

func TestHost2HolderStartVTFailureDoesNotLeakGoroutine(t *testing.T) {
	h := newTestHolderForHost2(t, "vtf23456")
	before := runtime.NumGoroutine()
	h.startVTWith(filepath.Join(t.TempDir(), "does-not-exist-vt"))
	if h.vt != nil {
		t.Fatal("h.vt != nil after failed startVTWith")
	}
	if h.life.ptyOutStop != nil {
		t.Fatal("h.life.ptyOutStop set after failed startVTWith")
	}
	runtime.Gosched()
	if after := runtime.NumGoroutine(); after > before+1 {
		t.Fatalf("goroutines grew from %d to %d after failed startVTWith", before, after)
	}
}
