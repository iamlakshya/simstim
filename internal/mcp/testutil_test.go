package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"sync"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	internalmcp "github.com/iamlakshya/simstim/internal/mcp"
	"github.com/iamlakshya/simstim/internal/schema"
)

type fakeConn struct {
	mu          sync.Mutex
	sessions    []client.Session
	startedArgs []client.NewArgs
	newErr      error
	peekData    []byte
	peekCols    int
	peekRows    int
	sentText    string
	sentEnter   bool
	policy      api.PolicySnapshot
}

func (f *fakeConn) NewSession(_ context.Context, a client.NewArgs) (*client.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.newErr != nil {
		return nil, f.newErr
	}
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

func (f *fakeConn) Sessions(_ context.Context) ([]client.Session, error) {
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
	return nil, &client.UserError{Code: "session_not_found", Kind: client.KindNotFound, Msg: "missing session"}
}

func (f *fakeConn) PolicyList(_ context.Context, _ string) (api.PolicySnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.policy, nil
}

func newTestStore(t *testing.T, hosts ...client.Host) *client.Store {
	t.Helper()
	dir := t.TempDir()
	store := client.NewStore(client.Roots{
		ConfigDir:  filepath.Join(dir, "config"),
		CacheDir:   filepath.Join(dir, "cache"),
		StateDir:   filepath.Join(dir, "state"),
		HomeDir:    filepath.Join(dir, "home"),
		RuntimeDir: filepath.Join(dir, "run"),
	})
	if len(hosts) > 0 {
		if err := store.SaveHosts(context.Background(), hosts); err != nil {
			t.Fatalf("SaveHosts: %v", err)
		}
	}
	return store
}

func connectInMemory(t *testing.T, srv *internalmcp.Server, opts *sdkmcp.ClientOptions) *sdkmcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	st, ct := sdkmcp.NewInMemoryTransports()
	ss, err := srv.MCPServer().Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { _ = ss.Close() })

	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-client", Version: "1.0.0"}, opts)
	cs, err := cli.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func decodeStructuredError(t *testing.T, res *sdkmcp.CallToolResult) schema.Error {
	t.Helper()
	if !res.IsError {
		t.Fatalf("expected isError=true, got %+v", res)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal structured error: %v", err)
	}
	var se schema.Error
	if err := json.Unmarshal(raw, &se); err != nil {
		t.Fatalf("unmarshal structured error: %v (raw=%s)", err, raw)
	}
	if se.Code == "" || se.Kind == "" || se.Message == "" || se.Try == "" || se.Exit == 0 {
		t.Errorf("incomplete schema.Error: %+v", se)
	}
	if len(res.Content) == 0 {
		t.Errorf("error result missing text content")
	}
	return se
}

func mustMarshalStructured(t *testing.T, res *sdkmcp.CallToolResult, schemaName string) []byte {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool returned isError=true: content=%+v structured=%+v", res.Content, res.StructuredContent)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal StructuredContent: %v", err)
	}
	if err := schema.Validate(schemaName, raw); err != nil {
		t.Fatalf("StructuredContent failed schema %q: %v\n%s", schemaName, err, raw)
	}
	return raw
}

type teeWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
	w   io.Writer
}

func (tw *teeWriter) Write(p []byte) (int, error) {
	tw.mu.Lock()
	tw.buf.Write(p)
	tw.mu.Unlock()
	return tw.w.Write(p)
}
