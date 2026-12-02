package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall"
)

func TestExitIsAliasForWallExit(t *testing.T) {
	asWall := func(e Exit) wall.Exit { return e }
	asSup := func(w wall.Exit) Exit { return w }
	e := asSup(asWall(Exit{Code: 7, Signal: "SIGTERM"}))
	if e.Code != 7 || e.Signal != "SIGTERM" {
		t.Fatalf("Exit alias mismatch: %+v", e)
	}
}

type singleWaitSandbox struct {
	waitCalls atomic.Int32
	done      chan struct{}
	once      sync.Once

	eventsMu sync.Mutex
	events   []string
}

func (s *singleWaitSandbox) record(ev string) {
	s.eventsMu.Lock()
	s.events = append(s.events, ev)
	s.eventsMu.Unlock()
}

func (s *singleWaitSandbox) Start(context.Context) (net.Conn, error) { return nil, nil }
func (s *singleWaitSandbox) Stop(context.Context, time.Duration) error {
	s.record("stop")
	s.once.Do(func() { close(s.done) })
	return nil
}
func (s *singleWaitSandbox) Kill() error {
	s.record("kill")
	s.once.Do(func() { close(s.done) })
	return nil
}
func (s *singleWaitSandbox) Destroy() error {
	s.record("destroy")
	return nil
}
func (s *singleWaitSandbox) Wait() Exit {
	s.waitCalls.Add(1)
	<-s.done
	s.record("wait_done")
	return Exit{Code: 0}
}

// TestWaitCallsSingleOwnerAcrossStopAndLinkClose verifies Agy #8: sbExit is the
// sole caller of s.sb.Wait() across finishStopReq and finishLinkClosed, and
// sbExit is drained before sb.Destroy runs.
func TestWaitCallsSingleOwnerAcrossStopAndLinkClose(t *testing.T) {
	runCase := func(t *testing.T, id string, linkClose bool) {
		home := testhome.TempDir(t, "sbo-")
		runDir := filepath.Join(home, "run")
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		t.Setenv("XDG_RUNTIME_DIR", runDir)

		m := &host.Manifest{Schema: 1, ID: id, Name: "single-wait", Agent: host.AgentInfo{Kind: "shell"}}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
		aud, err := openAuditLog(paths.AuditLog(id))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = aud.Close() })

		supConn, guestConn := net.Pipe()
		supLink := link.New(supConn, link.Supervisor, link.Options{})
		guestLink := link.New(guestConn, link.Guest, link.Options{})
		t.Cleanup(func() {
			_ = supLink.Close()
			_ = guestLink.Close()
		})

		guestCtlCh := make(chan *link.Stream, 1)
		go func() {
			if st, err := guestLink.Accept(context.Background()); err == nil {
				guestCtlCh <- st
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ctlSt, err := supLink.Open(ctx, link.KindCtl, nil)
		if err != nil {
			t.Fatal(err)
		}
		guestCtl := <-guestCtlCh

		sb := &singleWaitSandbox{done: make(chan struct{})}
		go func() {
			r := bufio.NewReader(guestCtl)
			w := proto.NewWriter(guestCtl)
			for {
				f, err := proto.Read(r)
				if err != nil {
					return
				}
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) != nil {
					continue
				}
				if req.Op == "stop" {
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
					sb.once.Do(func() { close(sb.done) })
					return
				}
			}
		}()

		sup := &Supervisor{
			id:         id,
			opt:        Options{StopGrace: 200 * time.Millisecond}.withDefaults(),
			log:        slog.New(slog.DiscardHandler),
			audit:      aud,
			sb:         sb,
			link:       supLink,
			ctl:        ctlSt,
			ctlW:       proto.NewWriter(ctlSt),
			limiter:    newEventLimiter(100),
			pending:    map[uint64]ctlPending{},
			m:          m,
			sessions:   map[string]*sandboxSession{id: {id: id, m: m}},
			conns:      map[net.Conn]struct{}{},
			doneCh:     make(chan struct{}),
			ctlDone:    make(chan struct{}),
			acceptDone: make(chan struct{}),
		}
		close(sup.acceptDone)
		sup.wg.Add(1)
		go sup.ctlReadLoop()

		sbExit := make(chan Exit, 1)
		go func() { sbExit <- sb.Wait() }()

		if linkClose {
			if err := sup.finishLinkClosed(sbExit); err != nil {
				t.Fatalf("finishLinkClosed: %v", err)
			}
		} else {
			if err := sup.finishStopReq(stopRequest{kind: stopKindStop, reason: "test"}, sbExit); err != nil {
				t.Fatalf("finishStopReq: %v", err)
			}
		}

		if got := sb.waitCalls.Load(); got != 1 {
			t.Fatalf("sb.Wait() calls = %d, want 1", got)
		}
		sb.eventsMu.Lock()
		evs := append([]string(nil), sb.events...)
		sb.eventsMu.Unlock()
		waitIdx, destroyIdx := -1, -1
		for i, ev := range evs {
			if ev == "wait_done" {
				waitIdx = i
			}
			if ev == "destroy" {
				destroyIdx = i
			}
		}
		if waitIdx < 0 || destroyIdx < 0 || waitIdx > destroyIdx {
			t.Fatalf("expected wait_done before destroy, got events: %v", evs)
		}
	}

	t.Run("finishStopReq", func(t *testing.T) { runCase(t, "swta2345", false) })
	t.Run("finishLinkClosed", func(t *testing.T) { runCase(t, "swtb2345", true) })
}

// TestFinishSandboxExitClosesEgressBeforeSocket verifies Codex #16:
// finishSandboxExit stops egress before closing the session socket.
func TestFinishSandboxExitClosesEgressBeforeSocket(t *testing.T) {
	home := testhome.TempDir(t, "eord-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	const id = "eord2345"
	m := &host.Manifest{Schema: 1, ID: id, Name: "egress-order", Agent: host.AgentInfo{Kind: "shell"}}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	aud, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	supConn, guestConn := net.Pipe()
	t.Cleanup(func() { _ = guestConn.Close() })
	supLink := link.New(supConn, link.Supervisor, link.Options{})

	var order []string
	var orderMu sync.Mutex
	record := func(s string) {
		orderMu.Lock()
		order = append(order, s)
		orderMu.Unlock()
	}

	sup := &Supervisor{
		id:         id,
		log:        slog.New(slog.DiscardHandler),
		audit:      aud,
		sb:         &singleWaitSandbox{done: make(chan struct{})},
		link:       supLink,
		m:          m,
		sessions:   map[string]*sandboxSession{id: {id: id, m: m}},
		conns:      map[net.Conn]struct{}{},
		doneCh:     make(chan struct{}),
		acceptDone: make(chan struct{}),
		egressStop: func() { record("egress_closed") },
	}
	if err := sup.listen(); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer close(sup.acceptDone)
		for {
			c, err := sup.ln.Accept()
			if err != nil {
				record("socket_closed")
				return
			}
			_ = c.Close()
		}
	}()

	if err := sup.finishSandboxExit(Exit{Code: 1}); err != nil {
		t.Fatalf("finishSandboxExit: %v", err)
	}

	orderMu.Lock()
	defer orderMu.Unlock()
	if len(order) < 2 || order[0] != "egress_closed" || order[1] != "socket_closed" {
		t.Fatalf("teardown order = %v, want [egress_closed socket_closed]", order)
	}
}

type blockingIdlePauseSandbox struct {
	singleWaitSandbox
	entered chan struct{}
	release chan struct{}
}

func (b *blockingIdlePauseSandbox) PauseAndSnapshot(context.Context, string) error {
	close(b.entered)
	<-b.release
	return context.Canceled
}
func (*blockingIdlePauseSandbox) ResumeVM(context.Context) error    { return nil }
func (*blockingIdlePauseSandbox) ShutdownVMM(context.Context) error { return nil }

// TestCheckIdleStopTracksIdlePauseOnCPWG verifies Agy #7: checkIdleStop tracks
// runIdlePauseMemory on s.cpWG so shutdown waits for it before returning.
func TestCheckIdleStopTracksIdlePauseOnCPWG(t *testing.T) {
	home := testhome.TempDir(t, "cpwg-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	const id = "cpwg2345"
	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "idle-pause-wg",
		Agent:  host.AgentInfo{Kind: "shell"},
		Status: host.Status{State: host.StateIdle},
		Wall:   &host.WallRecord{Level: api.LevelMicroVM, Driver: "chv"},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	aud, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	supConn, guestConn := net.Pipe()
	supLink := link.New(supConn, link.Supervisor, link.Options{})
	guestLink := link.New(guestConn, link.Guest, link.Options{})
	t.Cleanup(func() {
		_ = supLink.Close()
		_ = guestLink.Close()
	})
	guestCtlCh := make(chan *link.Stream, 1)
	go func() {
		if st, err := guestLink.Accept(context.Background()); err == nil {
			guestCtlCh <- st
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctlSt, err := supLink.Open(ctx, link.KindCtl, nil)
	if err != nil {
		t.Fatal(err)
	}
	guestCtl := <-guestCtlCh
	go func() {
		r := bufio.NewReader(guestCtl)
		w := proto.NewWriter(guestCtl)
		for {
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				continue
			}
			_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
		}
	}()

	sb := &blockingIdlePauseSandbox{
		singleWaitSandbox: singleWaitSandbox{done: make(chan struct{})},
		entered:           make(chan struct{}),
		release:           make(chan struct{}),
	}
	sup := &Supervisor{
		id:         id,
		opt:        Options{IdleStop: 50 * time.Millisecond, StopGrace: 200 * time.Millisecond, DiskUsageFunc: func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true }}.withDefaults(),
		log:        slog.New(slog.DiscardHandler),
		audit:      aud,
		sb:         sb,
		link:       supLink,
		ctl:        ctlSt,
		ctlW:       proto.NewWriter(ctlSt),
		limiter:    newEventLimiter(100),
		pending:    map[uint64]ctlPending{},
		m:          m,
		sessions:   map[string]*sandboxSession{id: {id: id, m: m}},
		conns:      map[net.Conn]struct{}{},
		stopCh:     make(chan stopRequest, 1),
		doneCh:     make(chan struct{}),
		ctlDone:    make(chan struct{}),
		acceptDone: make(chan struct{}),
		idleBusyAt: time.Now().Add(-time.Second),
	}
	close(sup.acceptDone)
	sup.wg.Add(1)
	go sup.ctlReadLoop()

	sup.checkIdleStop(time.Now())
	select {
	case <-sb.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("runIdlePauseMemory did not start")
	}

	sbExit := make(chan Exit, 1)
	go func() { sbExit <- sb.Wait() }()

	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		_ = sup.finishStopReq(stopRequest{kind: stopKindStop, reason: "concurrent stop"}, sbExit)
	}()

	// finishStopReq must stay blocked in cpWG.Wait while runIdlePauseMemory runs.
	select {
	case <-stopDone:
		t.Fatal("finishStopReq returned before runIdlePauseMemory exited")
	case <-time.After(60 * time.Millisecond):
	}

	close(sb.release)
	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("finishStopReq did not finish after runIdlePauseMemory exited")
	}
}
