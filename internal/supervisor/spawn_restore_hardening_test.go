package supervisor

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestHandleSpawnRollsBackOnSaveChildFailureAndDefersExtraAgents(t *testing.T) {
	t.Run("failed_guest_spawn_does_not_record_extra_agent", func(t *testing.T) {
		sup, gr, gw := newFakeCtlSupervisor(t, "spex2345")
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
					_ = gw.WriteJSON(proto.TResponse, proto.Response{
						ID:    req.ID,
						OK:    false,
						Error: &proto.Error{Code: "spawn_failed", Message: "boom"},
					})
				}
			}
		}()

		raw, _ := json.Marshal(SpawnPayload{
			Manifest: host.Manifest{
				ID:    "chxa2345",
				Agent: host.AgentInfo{Kind: "codex", Argv: []string{"codex"}},
			},
		})
		var buf bytes.Buffer
		sup.handleSpawn(proto.NewWriter(&buf), proto.Request{ID: 1, Op: api.OpSpawn, Args: raw})
		resp := readSingleResp(t, &buf)
		if resp.OK {
			t.Fatal("expected spawn failure")
		}
		sup.mu.Lock()
		extras := slices.Clone(sup.m.Wall.ExtraAgents)
		sup.mu.Unlock()
		if len(extras) != 0 {
			t.Fatalf("ExtraAgents mutated on failed spawn: %v", extras)
		}
	})

	t.Run("save_child_failure_rolls_back_socket_tracking_and_extra_agents", func(t *testing.T) {
		sup, gr, gw := newFakeCtlSupervisor(t, "spsv2345")
		const childID = "chsa2345"

		// Block manifest.json with a directory so saveChild fails.
		mPath := paths.Manifest(childID)
		if err := os.MkdirAll(mPath, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(paths.SessionDir(childID)) })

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
					res, _ := json.Marshal(guest.SpawnResp{PID: 5555, Cols: 80, Rows: 24})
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
				Agent: host.AgentInfo{Kind: "codex", Argv: []string{"codex"}},
			},
		})
		var buf bytes.Buffer
		sup.handleSpawn(proto.NewWriter(&buf), proto.Request{ID: 1, Op: api.OpSpawn, Args: raw})
		resp := readSingleResp(t, &buf)
		if resp.OK || resp.Error == nil || resp.Error.Code != "save_failed" {
			t.Fatalf("spawn with blocked manifest = %+v, want save_failed", resp)
		}
		select {
		case got := <-killed:
			if got != childID {
				t.Fatalf("rollback kill_session = %q, want %q", got, childID)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("missing kill_session rollback on saveChild failure")
		}
		if _, err := os.Stat(paths.Socket(childID)); !os.IsNotExist(err) {
			t.Fatalf("child socket still exists after saveChild rollback: %v", err)
		}
		sup.mu.Lock()
		_, tracked := sup.sessions[childID]
		extras := slices.Clone(sup.m.Wall.ExtraAgents)
		sup.mu.Unlock()
		if tracked {
			t.Fatal("child still tracked in s.sessions after saveChild rollback")
		}
		if len(extras) != 0 {
			t.Fatalf("ExtraAgents mutated after saveChild rollback: %v", extras)
		}
	})

	t.Run("save_child_failure_with_refused_rollback_returns_retained_metadata", func(t *testing.T) {
		sup, gr, gw := newFakeCtlSupervisor(t, "sprt2345")
		const childID = "chrt2345"

		mPath := paths.Manifest(childID)
		if err := os.MkdirAll(mPath, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			sup.closeChildSockets()
			_ = os.RemoveAll(paths.SessionDir(childID))
		})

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
					res, _ := json.Marshal(guest.SpawnResp{PID: 5555, Cols: 80, Rows: 24})
					_ = gw.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				case "kill_session":
					_ = gw.WriteJSON(proto.TResponse, proto.Response{
						ID:    req.ID,
						OK:    false,
						Error: &proto.Error{Code: "kill_failed", Message: "guest refused rollback"},
					})
				}
			}
		}()

		raw, _ := json.Marshal(SpawnPayload{
			Manifest: host.Manifest{
				ID:    childID,
				Agent: host.AgentInfo{Kind: "codex", Argv: []string{"codex"}},
			},
		})
		var buf bytes.Buffer
		sup.handleSpawn(proto.NewWriter(&buf), proto.Request{ID: 1, Op: api.OpSpawn, Args: raw})
		resp := readSingleResp(t, &buf)
		if resp.OK || resp.Error == nil || resp.Error.Code != "save_failed" {
			t.Fatalf("spawn with blocked manifest + refused rollback = %+v, want save_failed", resp)
		}
		var retained host.SpawnRetainedData
		if err := json.Unmarshal(resp.Error.Data, &retained); err != nil {
			t.Fatalf("unmarshal SpawnRetainedData (%q): %v", string(resp.Error.Data), err)
		}
		if !retained.Retained || retained.ID != childID || retained.SandboxOf != "sprt2345" || retained.AgentPID != 5555 || retained.State != host.StateWorking {
			t.Fatalf("SpawnRetainedData = %+v, want Retained=true ID=%s SandboxOf=sprt2345 AgentPID=5555 State=working", retained, childID)
		}
		sup.mu.Lock()
		_, tracked := sup.sessions[childID]
		sup.mu.Unlock()
		if !tracked {
			t.Fatal("child dropped from s.sessions despite refused rollback")
		}
	})

	t.Run("successful_spawn_serializes_extra_agent_under_policyMu", func(t *testing.T) {
		sup, gr, gw := newFakeCtlSupervisor(t, "sppm2345")
		const childID = "chpm2345"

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
					res, _ := json.Marshal(guest.SpawnResp{PID: 5556, Cols: 80, Rows: 24})
					_ = gw.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				}
			}
		}()

		raw, _ := json.Marshal(SpawnPayload{
			Manifest: host.Manifest{
				ID:    childID,
				Agent: host.AgentInfo{Kind: "codex", Argv: []string{"codex"}},
			},
		})
		sup.policyMu.Lock()
		done := make(chan proto.Response, 1)
		go func() {
			var buf bytes.Buffer
			sup.handleSpawn(proto.NewWriter(&buf), proto.Request{ID: 1, Op: api.OpSpawn, Args: raw})
			done <- readSingleResp(t, &buf)
		}()

		select {
		case resp := <-done:
			sup.policyMu.Unlock()
			t.Fatalf("handleSpawn completed while policyMu was held: %+v", resp)
		case <-time.After(60 * time.Millisecond):
		}
		sup.policyMu.Unlock()

		select {
		case resp := <-done:
			if !resp.OK {
				t.Fatalf("handleSpawn failed: %+v", resp)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("handleSpawn did not finish after policyMu unlock")
		}
		sup.mu.Lock()
		extras := slices.Clone(sup.m.Wall.ExtraAgents)
		sup.mu.Unlock()
		if !slices.Contains(extras, "codex") {
			t.Fatalf("ExtraAgents = %v, want codex", extras)
		}
	})
}

func TestKillChildSessionRetainsTrackingOnFailureAndReportsSaveError(t *testing.T) {
	sup, gr, gw := newFakeCtlSupervisor(t, "kcfa2345")
	const childID = "kcha2345"

	var attempts atomic.Int32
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
			if req.Op == "kill_session" {
				if attempts.Add(1) == 1 {
					_ = gw.WriteJSON(proto.TResponse, proto.Response{
						ID:    req.ID,
						OK:    false,
						Error: &proto.Error{Code: "kill_failed", Message: "busy"},
					})
					continue
				}
				_ = gw.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
			}
		}
	}()

	sock, ln, lerr := listenChildSocket(childID)
	if lerr != nil {
		t.Fatalf("listenChildSocket: %+v", lerr)
	}
	child := &sandboxSession{
		id: childID,
		m:  &host.Manifest{Schema: 1, ID: childID, SandboxOf: sup.id},
		ln: ln,
	}
	sup.mu.Lock()
	sup.sessions[childID] = child
	sup.mu.Unlock()
	sup.startChildAcceptLoop(child)

	// First kill fails: child must stay tracked and socket must stay open for retry.
	var buf1 bytes.Buffer
	sup.handleKill(childID, proto.NewWriter(&buf1), proto.Request{ID: 1, Op: "kill"})
	resp1 := readSingleResp(t, &buf1)
	if resp1.OK || resp1.Error == nil || resp1.Error.Code != "kill_failed" {
		t.Fatalf("first kill = %+v, want kill_failed", resp1)
	}
	sup.mu.Lock()
	stillTracked := sup.sessions[childID] == child
	sup.mu.Unlock()
	if !stillTracked {
		t.Fatal("child removed from s.sessions after failed kill_session")
	}
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("child socket removed after failed kill_session: %v", err)
	}

	// Block child manifest save before retry: kill must untrack/close socket and report save_failed.
	mPath := paths.Manifest(childID)
	if err := os.MkdirAll(mPath, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(paths.SessionDir(childID)) })

	var buf2 bytes.Buffer
	sup.handleKill(childID, proto.NewWriter(&buf2), proto.Request{ID: 2, Op: "kill"})
	resp2 := readSingleResp(t, &buf2)
	if resp2.OK || resp2.Error == nil || resp2.Error.Code != "save_failed" {
		t.Fatalf("second kill with blocked manifest = %+v, want save_failed", resp2)
	}
	sup.mu.Lock()
	_, trackedAfter := sup.sessions[childID]
	sup.mu.Unlock()
	if trackedAfter {
		t.Fatal("child still tracked after successful guest kill_session")
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("child socket still exists after kill: %v", err)
	}
}

func TestPrepareResumedChildrenRejectsInvalidAndDeduplicates(t *testing.T) {
	sup, _, _ := newFakeCtlSupervisor(t, "rsma2345")
	const childID = "rsca2345"

	cm := &host.Manifest{
		Schema:    1,
		ID:        childID,
		SandboxOf: sup.id,
		Name:      "resumed-child",
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
	}
	if err := cm.Save(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(paths.SessionDir(childID)) })

	// Create a file outside sessions dir to confirm path traversal IDs are never loaded.
	outsideDir := filepath.Dir(paths.SessionsDir())
	if err := os.WriteFile(filepath.Join(outsideDir, "manifest.json"), []byte(`{"id":"escape"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	prepared := sup.prepareResumedChildren([]guest.ResumedHolder{
		{Session: "../escape", Alive: true, AgentPID: 100},
		{Session: childID, Alive: true, AgentPID: 201},
		{Session: childID, Alive: true, AgentPID: 202},
	}, "unit.service", time.Now().UTC())
	defer closePreparedChildren(prepared, true)

	if len(prepared) != 1 {
		t.Fatalf("prepared len = %d, want 1 (invalid and duplicate entries must be skipped)", len(prepared))
	}
	if prepared[0].id != childID || prepared[0].m.Run.AgentPID != 201 {
		t.Fatalf("prepared[0] = (id=%q pid=%d), want (%q, 201)", prepared[0].id, prepared[0].m.Run.AgentPID, childID)
	}
}
