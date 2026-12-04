package host

import (
	"bufio"
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/ring"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestLimitedHookConnsIsolatedBoundedAndClosedAfterHook(t *testing.T) {
	outsideSessionForTest(t)
	root := testhome.TempDir(t, "hcon")
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(root, "run"))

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
