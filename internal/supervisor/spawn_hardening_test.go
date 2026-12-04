package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func newFakeCtlSupervisor(t *testing.T, id string) (*Supervisor, *bufio.Reader, *proto.Writer) {
	t.Helper()
	home := testhome.TempDir(t, "spwn-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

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
		t.Fatalf("open ctl: %v", err)
	}
	guestCtl := <-guestCtlCh

	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "primary",
		Cwd:    "/work/repo",
		Agent:  host.AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Wall:   &host.WallRecord{Level: "process", Driver: "plain"},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	aud, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	sup := &Supervisor{
		id:          id,
		wallNoneSet: true,
		log:         slog.New(slog.DiscardHandler),
		audit:       aud,
		m:           m,
		sessions:    map[string]*sandboxSession{id: {id: id, m: m}},
		link:        supLink,
		ctl:         ctlSt,
		ctlW:        proto.NewWriter(ctlSt),
		limiter:     newEventLimiter(1000),
		pending:     map[uint64]ctlPending{},
		conns:       map[net.Conn]struct{}{},
		doneCh:      make(chan struct{}),
		ctlDone:     make(chan struct{}),
		acceptDone:  make(chan struct{}),
	}
	sup.wg.Add(1)
	go sup.ctlReadLoop()
	t.Cleanup(func() {
		sup.closeChildSockets()
		close(sup.doneCh)
		_ = supLink.Close()
		sup.wg.Wait()
	})

	return sup, bufio.NewReader(guestCtl), proto.NewWriter(guestCtl)
}

func readSingleResp(t *testing.T, buf *bytes.Buffer) proto.Response {
	t.Helper()
	f, err := proto.Read(bufio.NewReader(buf))
	if err != nil {
		t.Fatalf("read response frame: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	return resp
}

// TestHandleSpawnRejectsInvalidSessionID verifies Agy #6 ID validation.
func TestHandleSpawnRejectsInvalidSessionID(t *testing.T) {
	sup, _, _ := newFakeCtlSupervisor(t, "spva2345")
	raw, _ := json.Marshal(SpawnPayload{
		Manifest: host.Manifest{
			ID:    "../escape",
			Agent: host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		},
	})
	var buf bytes.Buffer
	sup.handleSpawn(proto.NewWriter(&buf), proto.Request{ID: 1, Op: api.OpSpawn, Args: raw})
	resp := readSingleResp(t, &buf)
	if resp.OK || resp.Error == nil || resp.Error.Code != "bad_request" {
		t.Fatalf("invalid id spawn = %+v, want bad_request", resp)
	}
}

// TestHandleSpawnBuffersEarlyEventsAndPreventsDuplicate verifies Codex #4 (early
// child events buffered before spawn completes are replayed in order) and Agy #6
// (concurrent duplicate spawn for the same ID is rejected while in flight).
func TestHandleSpawnBuffersEarlyEventsAndPreventsDuplicate(t *testing.T) {
	sup, gr, gw := newFakeCtlSupervisor(t, "spv22345")
	const childID = "chld2345"

	inFlight := make(chan struct{})
	release := make(chan struct{})
	var spawnCalls atomic.Int32
	go func() {
		for {
			f, err := proto.Read(gr)
			if err != nil {
				return
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				continue
			}
			if req.Op == "spawn" {
				spawnCalls.Add(1)
				close(inFlight)
				// Emit early child events BEFORE sending the spawn reply!
				_ = gw.WriteJSON(proto.TEvent, guest.Event{
					Type:     "agent_id",
					Session:  childID,
					AgentID:  "33333333-3333-3333-3333-333333333333",
					IDSource: "hook",
				})
				_ = gw.WriteJSON(proto.TEvent, guest.Event{
					Type:     "ended",
					Session:  childID,
					ExitCode: 0,
				})
				<-release
				res, _ := json.Marshal(guest.SpawnResp{PID: 4242, Cols: 100, Rows: 30})
				_ = gw.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			}
		}
	}()

	payload := SpawnPayload{
		Manifest: host.Manifest{
			ID:    childID,
			Name:  "child-early",
			Agent: host.AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		},
	}
	raw, _ := json.Marshal(payload)

	var buf1 bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sup.handleSpawn(proto.NewWriter(&buf1), proto.Request{ID: 1, Op: api.OpSpawn, Args: raw})
	}()

	<-inFlight
	// Give ctlReadLoop time to receive and buffer the early child events.
	time.Sleep(40 * time.Millisecond)

	// Second concurrent spawn with the same ID must be rejected immediately.
	var buf2 bytes.Buffer
	sup.handleSpawn(proto.NewWriter(&buf2), proto.Request{ID: 2, Op: api.OpSpawn, Args: raw})
	resp2 := readSingleResp(t, &buf2)
	if resp2.OK || resp2.Error == nil || resp2.Error.Code != "bad_request" {
		t.Fatalf("duplicate concurrent spawn = %+v, want bad_request", resp2)
	}

	close(release)
	wg.Wait()

	resp1 := readSingleResp(t, &buf1)
	if !resp1.OK {
		t.Fatalf("first spawn failed: %+v", resp1.Error)
	}
	if spawnCalls.Load() != 1 {
		t.Fatalf("guest spawn calls = %d, want 1", spawnCalls.Load())
	}
	var saved host.Manifest
	if err := json.Unmarshal(resp1.Result, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Agent.AgentSessionID != "33333333-3333-3333-3333-333333333333" {
		t.Fatalf("early agent_id event lost: got %q", saved.Agent.AgentSessionID)
	}
	if saved.Status.State != host.StateExited {
		t.Fatalf("early ended event lost: status = %+v, want exited", saved.Status)
	}
}

// TestHandleSpawnRollsBackOnTimeoutInvalidReplyAndDirFailure verifies Codex #11,
// Codex #13, and Agy #6: every post-dispatch failure sends kill_session over a
// fresh bounded context and cleans up the pending reservation.
func TestHandleSpawnRollsBackOnTimeoutInvalidReplyAndDirFailure(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		sup, gr, gw := newFakeCtlSupervisor(t, "spvc2345")
		sup.spawnTimeoutOverride = 80 * time.Millisecond
		const childID = "tmoa2345"

		killed := make(chan string, 1)
		go func() {
			for {
				f, err := proto.Read(gr)
				if err != nil {
					return
				}
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) != nil {
					continue
				}
				switch req.Op {
				case "spawn":
					// Do not reply to spawn -> triggers timeout.
				case "kill_session":
					var kr guest.KillSessionReq
					_ = json.Unmarshal(req.Args, &kr)
					killed <- kr.Session
					_ = gw.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
				}
			}
		}()

		raw, _ := json.Marshal(SpawnPayload{
			Manifest: host.Manifest{
				ID:    childID,
				Agent: host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			},
		})
		var buf bytes.Buffer
		sup.handleSpawn(proto.NewWriter(&buf), proto.Request{ID: 1, Op: api.OpSpawn, Args: raw})
		resp := readSingleResp(t, &buf)
		if resp.OK {
			t.Fatal("expected timeout error on spawn")
		}
		select {
		case got := <-killed:
			if got != childID {
				t.Fatalf("kill_session target = %q, want %q", got, childID)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("missing kill_session rollback after spawn timeout")
		}
		sup.mu.Lock()
		_, stillPresent := sup.sessions[childID]
		sup.mu.Unlock()
		if stillPresent {
			t.Fatal("pending session entry leaked after spawn timeout")
		}
	})

	t.Run("invalid_pid_reply", func(t *testing.T) {
		sup, gr, gw := newFakeCtlSupervisor(t, "spvd2345")
		const childID = "pida2345"

		killed := make(chan string, 1)
		go func() {
			for {
				f, err := proto.Read(gr)
				if err != nil {
					return
				}
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) != nil {
					continue
				}
				switch req.Op {
				case "spawn":
					res, _ := json.Marshal(guest.SpawnResp{PID: 0})
					_ = gw.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				case "kill_session":
					var kr guest.KillSessionReq
					_ = json.Unmarshal(req.Args, &kr)
					killed <- kr.Session
					_ = gw.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
				}
			}
		}()

		raw, _ := json.Marshal(SpawnPayload{
			Manifest: host.Manifest{
				ID:    childID,
				Agent: host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			},
		})
		var buf bytes.Buffer
		sup.handleSpawn(proto.NewWriter(&buf), proto.Request{ID: 1, Op: api.OpSpawn, Args: raw})
		resp := readSingleResp(t, &buf)
		if resp.OK || resp.Error == nil || resp.Error.Code != "spawn_failed" {
			t.Fatalf("PID=0 spawn = %+v, want spawn_failed", resp)
		}
		select {
		case got := <-killed:
			if got != childID {
				t.Fatalf("kill_session target = %q, want %q", got, childID)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("missing kill_session rollback after PID=0 reply")
		}
	})

	t.Run("dir_failure", func(t *testing.T) {
		sup, gr, gw := newFakeCtlSupervisor(t, "spve2345")
		const childID = "dirf2345"

		// Block the child socket directory with a regular file so EnsurePrivateDir fails.
		sockDir := filepath.Dir(paths.Socket(childID))
		if err := os.MkdirAll(filepath.Dir(sockDir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sockDir, []byte("blocker"), 0o600); err != nil {
			t.Fatal(err)
		}

		killed := make(chan string, 1)
		go func() {
			for {
				f, err := proto.Read(gr)
				if err != nil {
					return
				}
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) != nil {
					continue
				}
				switch req.Op {
				case "spawn":
					res, _ := json.Marshal(guest.SpawnResp{PID: 9001})
					_ = gw.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				case "kill_session":
					var kr guest.KillSessionReq
					_ = json.Unmarshal(req.Args, &kr)
					killed <- kr.Session
					_ = gw.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
				}
			}
		}()

		raw, _ := json.Marshal(SpawnPayload{
			Manifest: host.Manifest{
				ID:    childID,
				Agent: host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			},
		})
		var buf bytes.Buffer
		sup.handleSpawn(proto.NewWriter(&buf), proto.Request{ID: 1, Op: api.OpSpawn, Args: raw})
		resp := readSingleResp(t, &buf)
		if resp.OK || resp.Error == nil || resp.Error.Code != "spawn_failed" {
			t.Fatalf("dir-failure spawn = %+v, want spawn_failed", resp)
		}
		select {
		case got := <-killed:
			if got != childID {
				t.Fatalf("kill_session target = %q, want %q", got, childID)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("missing kill_session rollback after EnsurePrivateDir failure")
		}
		if len(resp.Error.Data) != 0 {
			t.Fatalf("confirmed rollback unexpectedly set Error.Data = %s", resp.Error.Data)
		}
	})

	t.Run("rollback_failed_sets_structured_data", func(t *testing.T) {
		sup, gr, gw := newFakeCtlSupervisor(t, "spvr2345")
		const childID = "rbfd2345"

		// Block the child socket directory so listenChildSocket fails before creating a socket.
		sockDir := filepath.Dir(paths.Socket(childID))
		if err := os.MkdirAll(filepath.Dir(sockDir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sockDir, []byte("blocker"), 0o600); err != nil {
			t.Fatal(err)
		}

		go func() {
			for {
				f, err := proto.Read(gr)
				if err != nil {
					return
				}
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) != nil {
					continue
				}
				switch req.Op {
				case "spawn":
					res, _ := json.Marshal(guest.SpawnResp{PID: 9002})
					_ = gw.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				case "kill_session":
					_ = gw.WriteJSON(proto.TResponse, proto.Response{
						ID:    req.ID,
						OK:    false,
						Error: &proto.Error{Code: "kill_failed", Message: "guest refused"},
					})
				}
			}
		}()

		raw, _ := json.Marshal(SpawnPayload{
			Manifest: host.Manifest{
				ID:    childID,
				Agent: host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			},
		})
		var buf bytes.Buffer
		sup.handleSpawn(proto.NewWriter(&buf), proto.Request{ID: 1, Op: api.OpSpawn, Args: raw})
		resp := readSingleResp(t, &buf)
		if resp.OK || resp.Error == nil {
			t.Fatalf("failed rollback spawn = %+v, want error", resp)
		}
		var data host.SpawnRetainedData
		if err := json.Unmarshal(resp.Error.Data, &data); err != nil || !data.Retained || data.ID != childID {
			t.Fatalf("Error.Data = %s (err=%v), want {retained:true, id:%q}", resp.Error.Data, err, childID)
		}
		sup.mu.Lock()
		_, stillTracked := sup.sessions[childID]
		sup.mu.Unlock()
		if !stillTracked {
			t.Fatal("child dropped from supervisor sessions despite failed rollback")
		}
	})
}

type trackingWriteCloser struct {
	closed atomic.Bool
}

func (w *trackingWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (w *trackingWriteCloser) Close() error {
	w.closed.Store(true)
	return nil
}

// TestKillChildSessionClosesSetupLog verifies Codex #12: killChildSession closes
// the child's open setupLog before removing it from s.sessions.
func TestKillChildSessionClosesSetupLog(t *testing.T) {
	sup, gr, gw := newFakeCtlSupervisor(t, "spvf2345")
	go func() {
		for {
			f, err := proto.Read(gr)
			if err != nil {
				return
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) != nil {
				continue
			}
			_ = gw.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
		}
	}()

	const childID = "kcla2345"
	tw := &trackingWriteCloser{}
	var _ io.WriteCloser = tw
	sup.mu.Lock()
	sup.sessions[childID] = &sandboxSession{
		id:       childID,
		m:        &host.Manifest{Schema: 1, ID: childID, SandboxOf: sup.id},
		setupLog: tw,
	}
	sup.mu.Unlock()

	if perr := sup.killChildSession(childID); perr != nil {
		t.Fatalf("killChildSession: %+v", perr)
	}
	if !tw.closed.Load() {
		t.Fatal("killChildSession did not close child.setupLog")
	}
	if _, err := os.Stat(paths.Manifest(childID)); err != nil && !strings.Contains(err.Error(), "no such file") {
		t.Fatalf("unexpected manifest stat error: %v", err)
	}
}
