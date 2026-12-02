package stdioapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/stdioapi"
)

type fakeConn struct {
	mu          sync.Mutex
	sessions    []client.Session
	startedArgs []client.NewArgs
	peekData    []byte
	peekCols    int
	peekRows    int
	sentText    string
	sentEnter   bool
	onList      func(context.Context) ([]client.Session, error)
}

func (f *fakeConn) NewSession(_ context.Context, a client.NewArgs) (*client.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startedArgs = append(f.startedArgs, a)
	s := client.Session{
		ID:        "abcd2345",
		Name:      a.Name,
		Agent:     a.Agent,
		Cwd:       a.Cwd,
		Alive:     true,
		State:     api.StateIdle,
		Cols:      max(a.Cols, 80),
		Rows:      max(a.Rows, 24),
		CreatedAt: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		Since:     time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		Wall:      &api.WallInfo{Level: a.Wall, Driver: "bwrap"},
	}
	if s.Name == "" {
		s.Name = "app"
	}
	f.sessions = append(f.sessions, s)
	return &s, nil
}

func (f *fakeConn) Close() {}

func (f *fakeConn) HasFeature(string) bool { return true }

func (f *fakeConn) CapProbe(_ context.Context, _ string) (api.CapProbe, error) {
	return api.CapProbe{Bwrap: true}, nil
}

func (f *fakeConn) Sessions(ctx context.Context) ([]client.Session, error) {
	if f.onList != nil {
		return f.onList(ctx)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]client.Session, len(f.sessions))
	copy(out, f.sessions)
	return out, nil
}

func (f *fakeConn) Peek(_ context.Context, _ string, _ int) ([]byte, int, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.peekData, f.peekCols, f.peekRows, nil
}

func (f *fakeConn) SendText(_ context.Context, _, text string, enter bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sentText = text
	f.sentEnter = enter
	return nil
}

func (f *fakeConn) Stop(_ context.Context, id string) (*client.StopResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.sessions {
		if f.sessions[i].ID == id {
			f.sessions[i].Alive = false
			f.sessions[i].State = api.StateStopped
			return &client.StopResult{Session: f.sessions[i]}, nil
		}
	}
	return nil, &client.UserError{Code: "session_not_found", Kind: client.KindNotFound, Msg: "missing"}
}

type fakeProvider struct {
	destroyed []string
}

func (p *fakeProvider) Name() string { return "fakeprov" }

func (p *fakeProvider) Create(_ context.Context, _ provider.Request) (client.Host, error) {
	return client.Host{}, errors.New("unused")
}

func (p *fakeProvider) Open(h client.Host) (client.Lifecycle, error) {
	return fakeLifecycle{host: h.Name, p: p}, nil
}

type fakeLifecycle struct {
	host string
	p    *fakeProvider
}

func (l fakeLifecycle) Status(context.Context) (string, error) { return client.MachineStopped, nil }

func (l fakeLifecycle) Start(context.Context) error { return nil }

func (l fakeLifecycle) Stop(context.Context) error { return nil }

func (l fakeLifecycle) Transport(context.Context, bool) (client.Transport, error) {
	return nil, errors.New("unused")
}

func (l fakeLifecycle) Destroy(context.Context) error {
	l.p.destroyed = append(l.p.destroyed, l.host)
	return nil
}

type wireMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data,omitempty"`
	} `json:"error,omitempty"`
}

type rpcHarness struct {
	t      *testing.T
	inW    *io.PipeWriter
	outR   *io.PipeReader
	lines  chan string
	done   chan error
	cancel context.CancelFunc
}

func startHarness(t *testing.T, eng *engine.Engine) *rpcHarness {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())

	srv := stdioapi.New(eng, "0.2.0-test", "1.0")
	done := make(chan error, 1)
	go func() {
		err := srv.Serve(ctx, inR, outW)
		_ = outW.Close()
		done <- err
	}()

	lines := make(chan string, 128)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(outR)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()

	h := &rpcHarness{t: t, inW: inW, outR: outR, lines: lines, done: done, cancel: cancel}
	t.Cleanup(func() {
		_ = inW.Close()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("server did not stop in time")
		}
		_ = outR.Close()
	})
	return h
}

func (h *rpcHarness) sendRaw(line string) {
	h.t.Helper()
	if _, err := io.WriteString(h.inW, line+"\n"); err != nil {
		h.t.Fatalf("write request: %v", err)
	}
}

func (h *rpcHarness) readRaw() string {
	h.t.Helper()
	select {
	case line, ok := <-h.lines:
		if !ok {
			h.t.Fatalf("stdout closed before message arrived")
		}
		return line
	case <-time.After(5 * time.Second):
		h.t.Fatalf("timed out waiting for JSON-RPC message")
		return ""
	}
}

func (h *rpcHarness) readMsg() (string, wireMsg) {
	h.t.Helper()
	raw := h.readRaw()
	var m wireMsg
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		h.t.Fatalf("invalid JSON line %q: %v", raw, err)
	}
	if m.JSONRPC != "2.0" {
		h.t.Fatalf("jsonrpc = %q, want 2.0 (line=%s)", m.JSONRPC, raw)
	}
	return raw, m
}

func (h *rpcHarness) call(id int, method string, params any) (wireMsg, []wireMsg) {
	h.t.Helper()
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	raw, err := json.Marshal(req)
	if err != nil {
		h.t.Fatal(err)
	}
	h.sendRaw(string(raw))

	wantID := fmt.Sprintf("%d", id)
	var notes []wireMsg
	for {
		_, m := h.readMsg()
		if len(m.ID) == 0 && m.Method != "" {
			notes = append(notes, m)
			continue
		}
		if string(m.ID) == wantID {
			return m, notes
		}
		h.t.Fatalf("unexpected response id %s while waiting for %s", string(m.ID), wantID)
	}
}

func newTestStore(t *testing.T, hosts ...client.Host) *client.Store {
	t.Helper()
	dir := t.TempDir()
	store := client.NewStore(client.Roots{
		ConfigDir:  dir + "/config",
		CacheDir:   dir + "/cache",
		StateDir:   dir + "/state",
		HomeDir:    dir + "/home",
		RuntimeDir: dir + "/run",
	})
	if len(hosts) > 0 {
		if err := store.SaveHosts(context.Background(), hosts); err != nil {
			t.Fatalf("SaveHosts: %v", err)
		}
	}
	return store
}

type failOnceWriter struct {
	mu     sync.Mutex
	failed bool
	w      io.Writer
	err    error
	onFail chan struct{}
}

func (f *failOnceWriter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.failed {
		f.failed = true
		if f.onFail != nil {
			close(f.onFail)
		}
		return 0, f.err
	}
	return f.w.Write(p)
}

type failNewConn struct {
	fakeConn
	err error
}

func (f *failNewConn) NewSession(_ context.Context, _ client.NewArgs) (*client.Session, error) {
	return nil, f.err
}

type signalPipeWriter struct {
	*io.PipeWriter
	writes     atomic.Int32
	signalAt   int32
	signalOnce sync.Once
	signalled  chan struct{}
}

func (w *signalPipeWriter) Write(p []byte) (int, error) {
	if w.writes.Add(1) == w.signalAt {
		w.signalOnce.Do(func() { close(w.signalled) })
	}
	return w.PipeWriter.Write(p)
}
