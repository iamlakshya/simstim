package host

import (
	"bufio"
	"bytes"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/ring"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

func newTestHolder(t *testing.T, id string) *Holder {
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

func TestLimitedHookConnsIsolatedBoundedAndClosedAfterHook(t *testing.T) {
	outsideSessionForTest(t)
	root := testhome.TempDir(t, "hcon")
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	origMax := maxHolderConns
	origLimited := maxLimitedConns
	origHello := holderHelloTimeout
	origLimTimeout := holderLimitedTimeout
	maxHolderConns = 4
	maxLimitedConns = 3
	holderHelloTimeout = 200 * time.Millisecond
	holderLimitedTimeout = 150 * time.Millisecond
	t.Cleanup(func() {
		maxHolderConns = origMax
		maxLimitedConns = origLimited
		holderHelloTimeout = origHello
		holderLimitedTimeout = origLimTimeout
	})

	const id = "connpool"
	h := &Holder{
		id:       id,
		m:        &Manifest{Schema: 1, ID: id, Name: "conn-iso", CreatedAt: time.Now().UTC()},
		log:      slog.New(slog.DiscardHandler),
		ring:     ring.New(4096),
		clients:  map[*hclient]struct{}{},
		exitedCh: make(chan struct{}),
		readDone: make(chan struct{}),
		life:     holderLifecycle{stopCh: make(chan stopReq, 1), doneCh: make(chan struct{})},
	}
	if err := h.listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { h.closeSockets() })
	go h.acceptLoop(h.ln, false)
	go h.acceptLoop(h.hookLn, true)

	// 1. Fill the entire limited connection pool with idle hook connections.
	var held []net.Conn
	t.Cleanup(func() {
		for _, c := range held {
			_ = c.Close()
		}
	})
	for i := range maxLimitedConns {
		c, err := net.DialTimeout("unix", h.hookSocketPath(), time.Second)
		if err != nil {
			t.Fatalf("dial hook %d: %v", i, err)
		}
		held = append(held, c)
		w := proto.NewWriter(c)
		if err := w.WriteJSON(proto.THello, proto.Hello{
			Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: roleHook,
		}); err != nil {
			t.Fatalf("hello %d: %v", i, err)
		}
		f, err := proto.Read(bufio.NewReader(c))
		if err != nil || f.Type != proto.THello {
			t.Fatalf("hello reply %d: %v %v", i, f.Type, err)
		}
	}

	// Legitimate control request on the session socket must still succeed immediately!
	if _, err := HolderRequest(id, "info", nil, time.Second); err != nil {
		t.Fatalf("full-access info request blocked by limited hook pool: %v", err)
	}

	// 2. Idle limited hook connections must be closed by holderLimitedTimeout.
	for i, c := range held {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := proto.Read(bufio.NewReader(c)); err == nil {
			t.Fatalf("idle hook conn %d was not closed after holderLimitedTimeout", i)
		}
	}

	// 3. A hook connection closes immediately after serving one hook request.
	c, err := net.DialTimeout("unix", h.hookSocketPath(), time.Second)
	if err != nil {
		t.Fatalf("dial single hook: %v", err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	w := proto.NewWriter(c)
	if err := w.WriteJSON(proto.THello, proto.Hello{
		Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: roleHook,
	}); err != nil {
		t.Fatal(err)
	}
	if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
		t.Fatalf("hello reply: %v %v", f.Type, err)
	}
	if err := w.WriteJSON(proto.TRequest, proto.Request{ID: 1, Op: "hook", Args: []byte(`{"event":"stop"}`)}); err != nil {
		t.Fatal(err)
	}
	if f, err := proto.Read(r); err != nil || f.Type != proto.TResponse {
		t.Fatalf("hook resp: %v %v", f.Type, err)
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := proto.Read(r); err == nil {
		t.Fatal("hook connection stayed open after serving one hook request")
	}
}

func TestHost2HolderReattachSingleWriterOrder(t *testing.T) {
	h := newTestHolder(t, "reatt234")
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
		h := newTestHolder(t, "helo2345")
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

		h := newTestHolder(t, "conn2345")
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

func TestHost2HolderSlowClientDroppedOnce(t *testing.T) {
	var logBuf bytes.Buffer
	h := newTestHolder(t, "slow2345")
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
