package host

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestAllAgentStateDirsAndKeepValidation(t *testing.T) {
	dirs := allAgentStateDirs()
	for _, a := range agents.All() {
		for _, want := range a.StateDirs {
			if !slices.Contains(dirs, want) {
				t.Errorf("allAgentStateDirs missing %q from agent %s", want, a.Kind)
			}
		}
	}
	got, err := validateKeepFiles([]string{".bash_history", ".bash_history"})
	if err != nil || !slices.Equal(got, []string{".bash_history"}) {
		t.Fatalf("validateKeepFiles = %v, %v", got, err)
	}
	if _, err := validateKeepFiles([]string{".bashrc"}); err == nil {
		t.Fatal("expected keep_refused error for .bashrc")
	}
}

func TestSandboxStopDeleteAndResumeArgvCommand(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	now := time.Now().UTC()
	pID, c1ID, c2ID := "sbprm222", "sbchd333", "sbchd444"
	pm := &Manifest{
		Schema: 1, ID: pID, Name: "app", CreatedAt: now,
		Agent:  AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Cwd:    "/work/app",
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: "process", Driver: "process"},
	}
	c1 := &Manifest{
		Schema: 1, ID: c1ID, Name: "app-sh", SandboxOf: pID, CreatedAt: now.Add(time.Second),
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/bash"}},
		Cwd:    "/work/app",
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: "process", Driver: "process"},
	}
	c2 := &Manifest{
		Schema: 1, ID: c2ID, Name: "dev", SandboxOf: pID, CreatedAt: now.Add(2 * time.Second),
		Agent:  AgentInfo{Kind: "custom", Argv: []string{"npm", "run", "dev"}, Command: []string{"npm", "run", "dev"}},
		Cwd:    "/work/app",
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: "process", Driver: "process"},
	}
	for _, mm := range []*Manifest{pm, c1, c2} {
		if err := mm.Save(); err != nil {
			t.Fatal(err)
		}
	}

	// Default child naming avoids collisions: app-sh is taken, so next is app-sh2.
	if name, derr := defaultChildName("app", pID, "shell"); derr != nil || name != "app-sh2" {
		t.Fatalf("defaultChildName = %q (%v), want app-sh2", name, derr)
	}

	// Custom command survives wake via resumeArgv.
	argv, _, err := resumeArgv(c2)
	if err != nil || !slices.Equal(argv, []string{"npm", "run", "dev"}) {
		t.Fatalf("resumeArgv(c2) = %v, %v; want [npm run dev]", argv, err)
	}

	// Stop on a child stops the whole sandbox and lists all 3 sessions.
	res, err := Stop(api.StopArgs{ID: c1ID})
	if err != nil {
		t.Fatalf("Stop(c1): %v", err)
	}
	if len(res.Sessions) != 3 {
		t.Fatalf("Stop.Sessions = %d, want 3", len(res.Sessions))
	}
	for _, id := range []string{pID, c1ID, c2ID} {
		lm, lerr := LoadManifest(id)
		if lerr != nil || lm.Status.State != StateStopped {
			t.Fatalf("session %s state after stop = %v, %v", id, lm, lerr)
		}
	}

	// Delete on child removes ONLY that child, keeping primary and sibling.
	if _, err := Delete(c1ID); err != nil {
		t.Fatalf("Delete(c1): %v", err)
	}
	if _, err := os.Stat(paths.SessionDir(c1ID)); !os.IsNotExist(err) {
		t.Fatal("child c1 directory still exists")
	}
	if _, err := LoadManifest(pID); err != nil {
		t.Fatalf("primary deleted when removing child: %v", err)
	}

	// Delete on primary destroys primary AND remaining child c2.
	dres, err := Delete(pID)
	if err != nil {
		t.Fatalf("Delete(primary): %v", err)
	}
	if len(dres.Sessions) != 2 {
		t.Fatalf("Delete(primary).Sessions = %d, want 2", len(dres.Sessions))
	}
	if _, err := os.Stat(paths.SessionDir(c2ID)); !os.IsNotExist(err) {
		t.Fatal("remaining child c2 still exists after primary delete")
	}
}

func TestStartDeferredRefusesChildSession(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	now := time.Now().UTC()
	child := &Manifest{
		Schema: 1, ID: "sbchd555", Name: "app-sh", SandboxOf: "sbprm222", CreatedAt: now,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    "/work/app",
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: "process", Driver: "process"},
	}
	if err := child.Save(); err != nil {
		t.Fatal(err)
	}

	_, err := StartDeferred(api.SessionStartArgs{ID: child.ID})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "bad_request" || pe.Hint == "" {
		t.Fatalf("StartDeferred(child) = %v, want *proto.Error{Code: bad_request} with Hint", err)
	}
}

func TestResumeChildInSandboxRefusesLiveStatusSequenceError(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	now := time.Now().UTC()
	pID := "sbprm666"
	pm := &Manifest{
		Schema: 1, ID: pID, Name: "app", CreatedAt: now,
		Agent:  AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Cwd:    "/work/app",
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: "process", Driver: "process"},
	}
	if err := pm.Save(); err != nil {
		t.Fatal(err)
	}
	listenFakeSessionSocket(t, pID)

	for _, tc := range []struct {
		id     string
		source string
	}{
		{id: "sbchd722", source: api.SourceOSC133},
		{id: "sbchd733", source: api.SourceOSC7501},
	} {
		t.Run(tc.source, func(t *testing.T) {
			child := &Manifest{
				Schema: 1, ID: tc.id, Name: "child-" + tc.source, SandboxOf: pID, CreatedAt: now,
				Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
				Cwd:    "/work/app",
				Status: Status{State: StateErrored, Source: tc.source, Reason: "exit 1", Since: now},
				Wall:   &WallRecord{Level: "process", Driver: "process"},
			}
			if err := child.Save(); err != nil {
				t.Fatal(err)
			}
			listenFakeSessionSocket(t, tc.id)

			_, err := Resume(api.ResumeArgs{ID: tc.id})
			var pe *proto.Error
			if !errors.As(err, &pe) || pe.Code != "agent_running" {
				t.Fatalf("Resume(%s) = %v, want *proto.Error{Code: agent_running}", tc.source, err)
			}
			if !alive(tc.id) {
				t.Fatalf("live child socket %s was stopped despite agent_running", tc.id)
			}
		})
	}
}

func listenMockSupervisorSpawn(t *testing.T, id string, failErr *proto.Error) (getReqs func() []SpawnSocketRequest) {
	t.Helper()
	return listenMockSupervisorSpawnHandler(t, id, func(w *proto.Writer, req proto.Request, sr SpawnSocketRequest) {
		if failErr != nil {
			_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: false, Error: failErr})
			return
		}
		res, _ := json.Marshal(sr.Manifest)
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
	})
}

func listenMockSupervisorSpawnHandler(t *testing.T, id string, onSpawn func(w *proto.Writer, req proto.Request, sr SpawnSocketRequest)) (getReqs func() []SpawnSocketRequest) {
	t.Helper()
	sock := paths.Socket(id)
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen %s: %v", sock, err)
	}
	var mu sync.Mutex
	var reqs []SpawnSocketRequest
	t.Cleanup(func() {
		_ = ln.Close()
		_ = os.Remove(sock)
	})
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				r := bufio.NewReader(conn)
				w := proto.NewWriter(conn)
				if _, err := proto.Read(r); err != nil {
					return
				}
				if err := w.WriteJSON(proto.THello, proto.Hello{
					Magic:    proto.Magic,
					Protocol: version.Protocol,
					Version:  version.Version,
					Role:     "supervisor",
				}); err != nil {
					return
				}
				f, err := proto.Read(r)
				if err != nil || f.Type != proto.TRequest {
					return
				}
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) != nil {
					return
				}
				if req.Op == api.OpSpawn {
					var sr SpawnSocketRequest
					_ = json.Unmarshal(req.Args, &sr)
					mu.Lock()
					reqs = append(reqs, sr)
					mu.Unlock()
					onSpawn(w, req, sr)
					return
				}
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true})
			}(c)
		}
	}()
	return func() []SpawnSocketRequest {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(reqs)
	}
}

func TestSpawnInSandboxEnforcesSecretIsolation(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	now := time.Now().UTC()
	pID := NewID()
	pm := &Manifest{
		Schema: 1, ID: pID, Name: "walled-app", CreatedAt: now,
		Agent:  AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Cwd:    "/work/app",
		Status: Status{State: StateWorking, Since: now},
		Wall: &WallRecord{
			Level:  api.LevelProcess,
			Driver: "process",
			BoundSecrets: []api.SecretBind{{
				Name:   "ANTHROPIC_API_KEY",
				Hosts:  []string{"api.anthropic.com"},
				Header: "x-api-key",
				Format: "{value}",
				Route:  "anthropic",
			}},
		},
	}
	if err := pm.Save(); err != nil {
		t.Fatal(err)
	}
	getReqs := listenMockSupervisorSpawn(t, pID, nil)

	// 1. Unbound secret without --expose fails closed with secret_unbound.
	var pe *proto.Error
	if _, err := SpawnInSandbox(NewArgs{
		In:      pID,
		Agent:   "shell",
		Argv:    []string{"/bin/sh"},
		Secrets: map[string]api.Secret{"UNBOUND_TOKEN": "secret-val"},
	}); !errors.As(err, &pe) || pe.Code != "secret_unbound" {
		t.Fatalf("unbound secret err = %v, want secret_unbound", err)
	}

	// 2. New bound secret not armed on primary is refused instead of leaking into SecretEnv.
	if _, err := SpawnInSandbox(NewArgs{
		In:      pID,
		Agent:   "shell",
		Argv:    []string{"/bin/sh"},
		Secrets: map[string]api.Secret{"OPENAI_API_KEY": "sk-openai-secret"},
	}); !errors.As(err, &pe) || pe.Code != "bad_secret" || !strings.Contains(pe.Message, "not armed on running sandbox") {
		t.Fatalf("unarmed bound secret err = %v, want bad_secret", err)
	}
	if got := getReqs(); len(got) != 0 {
		t.Fatalf("mock supervisor unexpectedly received %d spawn requests on refusal", len(got))
	}

	// 3. Already-bound primary secret + explicitly exposed secret: only exposed secret enters SecretEnv.
	info, err := SpawnInSandbox(NewArgs{
		In:             pID,
		Agent:          "shell",
		Argv:           []string{"/bin/sh"},
		Secrets:        map[string]api.Secret{"ANTHROPIC_API_KEY": "sk-ant-raw", "EXPOSED_TOKEN": "exp-val"},
		ExposedSecrets: []string{"EXPOSED_TOKEN"},
	})
	if err != nil {
		t.Fatalf("SpawnInSandbox(bound+exposed): %v", err)
	}
	reqs := getReqs()
	if len(reqs) != 1 {
		t.Fatalf("spawn requests = %d, want 1", len(reqs))
	}
	if !slices.Equal(reqs[0].SecretEnv, []string{"EXPOSED_TOKEN=exp-val"}) {
		t.Fatalf("SecretEnv = %v, want only [EXPOSED_TOKEN=exp-val] (must not leak bound key)", reqs[0].SecretEnv)
	}

	// 4. Resuming that child while primary is running also never leaks ANTHROPIC_API_KEY into SecretEnv.
	res, err := Resume(api.ResumeArgs{
		ID:      info.ID,
		Secrets: map[string]api.Secret{"ANTHROPIC_API_KEY": "sk-ant-raw", "EXPOSED_TOKEN": "exp-val-2"},
	})
	if err != nil {
		t.Fatalf("Resume(child): %v", err)
	}
	if res == nil {
		t.Fatal("Resume(child) returned nil")
	}
	reqs = getReqs()
	if len(reqs) != 2 {
		t.Fatalf("spawn requests after resume = %d, want 2", len(reqs))
	}
	if !slices.Equal(reqs[1].SecretEnv, []string{"EXPOSED_TOKEN=exp-val-2"}) {
		t.Fatalf("resume SecretEnv = %v, want only [EXPOSED_TOKEN=exp-val-2]", reqs[1].SecretEnv)
	}

	// 4. Explicit supervisor refusal removes the uncommitted child dir;
	// a lost transport response after commit retains the live child dir and manifest.
	pRefuseID := NewID()
	pRefuse := &Manifest{
		Schema: 1, ID: pRefuseID, Name: "refuse-app", CreatedAt: now,
		Agent:  AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Cwd:    "/work/app",
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := pRefuse.Save(); err != nil {
		t.Fatal(err)
	}
	getRefuseReqs := listenMockSupervisorSpawn(t, pRefuseID, &proto.Error{Code: "spawn_failed", Message: "refused"})
	if _, err := SpawnInSandbox(NewArgs{In: pRefuseID, Agent: "shell", Argv: []string{"/bin/sh"}}); !errors.As(err, &pe) || pe.Code != "spawn_failed" {
		t.Fatalf("SpawnInSandbox(refused) = %v, want spawn_failed", err)
	}
	refuseReqs := getRefuseReqs()
	if len(refuseReqs) != 1 {
		t.Fatalf("refuse spawn requests = %d, want 1", len(refuseReqs))
	}
	if _, err := os.Stat(paths.SessionDir(refuseReqs[0].Manifest.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused child session dir still exists: %v", err)
	}

	pDropID := NewID()
	pDrop := &Manifest{
		Schema: 1, ID: pDropID, Name: "drop-app", CreatedAt: now,
		Agent:  AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Cwd:    "/work/app",
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := pDrop.Save(); err != nil {
		t.Fatal(err)
	}
	getDropReqs := listenMockSupervisorSpawnHandler(t, pDropID, func(_ *proto.Writer, _ proto.Request, sr SpawnSocketRequest) {
		committed := sr.Manifest
		committed.Status.State = StateWorking
		_ = committed.Save()
		listenFakeSessionSocket(t, committed.ID)
		// Return without writing TResponse to simulate a dropped connection after commit.
	})
	_, dropErr := SpawnInSandbox(NewArgs{In: pDropID, Agent: "shell", Argv: []string{"/bin/sh"}})
	if !errors.Is(dropErr, io.EOF) {
		t.Fatalf("SpawnInSandbox(dropped response) = %v, want error wrapping io.EOF", dropErr)
	}
	dropReqs := getDropReqs()
	if len(dropReqs) != 1 {
		t.Fatalf("dropped spawn requests = %d, want 1", len(dropReqs))
	}
	committedID := dropReqs[0].Manifest.ID
	if !alive(committedID) {
		t.Fatalf("committed child %s is no longer alive", committedID)
	}
	reloaded, err := LoadManifest(committedID)
	if err != nil || reloaded.Status.State != StateWorking {
		t.Fatalf("committed child manifest after dropped response = (%+v, %v), want preserved working manifest", reloaded, err)
	}

	// 5. Explicit supervisor error carrying SpawnRetainedData preserves the child
	// directory and merges recovery metadata into manifest.json even when !alive(id) (R4 #3).
	pRetainID := NewID()
	pRetain := &Manifest{
		Schema: 1, ID: pRetainID, Name: "retain-app", CreatedAt: now,
		Agent:  AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Cwd:    "/work/app",
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := pRetain.Save(); err != nil {
		t.Fatal(err)
	}
	getRetainReqs := listenMockSupervisorSpawnHandler(t, pRetainID, func(w *proto.Writer, req proto.Request, sr SpawnSocketRequest) {
		data, _ := json.Marshal(SpawnRetainedData{
			Retained:  true,
			ID:        sr.Manifest.ID,
			SandboxOf: pRetainID,
			HolderPID: 4321,
			AgentPID:  8765,
			Unit:      "session-retain.service",
			State:     StateWorking,
			Reason:    "could not save spawned session manifest; rollback failed",
		})
		_ = w.WriteJSON(proto.TResponse, proto.Response{
			ID: req.ID,
			OK: false,
			Error: &proto.Error{
				Code:    "save_failed",
				Message: "could not save spawned session manifest; rollback failed",
				Hint:    "Check ls and stop the retained session.",
				Data:    data,
			},
		})
	})
	if _, err := SpawnInSandbox(NewArgs{In: pRetainID, Agent: "shell", Argv: []string{"/bin/sh"}}); !errors.As(err, &pe) || pe.Code != "save_failed" {
		t.Fatalf("SpawnInSandbox(retained rollback failure) = %v, want save_failed", err)
	}
	retainReqs := getRetainReqs()
	if len(retainReqs) != 1 {
		t.Fatalf("retain spawn requests = %d, want 1", len(retainReqs))
	}
	retainedID := retainReqs[0].Manifest.ID
	if alive(retainedID) {
		t.Fatalf("test expected !alive(%s) to exercise non-socket retention path", retainedID)
	}
	retainedM, err := LoadManifest(retainedID)
	if err != nil {
		t.Fatalf("retained child manifest was deleted on rollback failure: %v", err)
	}
	if retainedM.Run.HolderPID != 4321 || retainedM.Run.AgentPID != 8765 || retainedM.Run.Unit != "session-retain.service" || retainedM.Status.State != StateWorking {
		t.Fatalf("retained child manifest missing recovery metadata: %+v", retainedM)
	}

	// 6. A legacy/fallback protocol error reporting "rollback failed" without
	// SpawnRetainedData must also preserve the child directory and manifest
	// when !alive(id).
	t.Run("message_rollback_failed", func(t *testing.T) {
		pRBID := NewID()
		pRB := &Manifest{
			Schema: 1, ID: pRBID, Name: "rb-message", CreatedAt: now,
			Agent:  AgentInfo{Kind: "claude", Argv: []string{"claude"}},
			Cwd:    "/work/app",
			Status: Status{State: StateWorking, Since: now},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		if err := pRB.Save(); err != nil {
			t.Fatal(err)
		}
		getRBReqs := listenMockSupervisorSpawn(t, pRBID, &proto.Error{
			Code:    "spawn_failed",
			Message: "listen failed; rollback failed: guest refused kill_session",
		})
		if _, err := SpawnInSandbox(NewArgs{In: pRBID, Agent: "shell", Argv: []string{"/bin/sh"}}); !errors.As(err, &pe) || pe.Code != "spawn_failed" {
			t.Fatalf("SpawnInSandbox(message_rollback_failed) = %v, want spawn_failed", err)
		}
		rbReqs := getRBReqs()
		if len(rbReqs) != 1 {
			t.Fatalf("rollback-failed spawn requests = %d, want 1", len(rbReqs))
		}
		childID := rbReqs[0].Manifest.ID
		if _, err := LoadManifest(childID); err != nil {
			t.Fatalf("child manifest deleted despite rollback-failed message: %v", err)
		}
	})
}

func TestResumeStoppedPrimaryRoutesSecretsSeparatelyAndWakeMarksError(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	now := time.Now().UTC()
	pID, cID := NewID(), NewID()
	pm := &Manifest{
		Schema: 1, ID: pID, Name: "primary-app", CreatedAt: now,
		Agent:   AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Cwd:     "/work/app",
		Status:  Status{State: StateStopped, Since: now},
		Wall:    &WallRecord{Level: api.LevelProcess, Driver: "process"},
		Secrets: []string{"PRIMARY_ONLY_SECRET"},
	}
	cm := &Manifest{
		Schema: 1, ID: cID, Name: "child-sh", SandboxOf: pID, CreatedAt: now.Add(time.Second),
		Agent:   AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:     "/work/app",
		Status:  Status{State: StateStopped, Since: now},
		Wall:    &WallRecord{Level: api.LevelProcess, Driver: "process", ExposedSecrets: []string{"CHILD_ONLY_SECRET"}},
		Secrets: []string{"CHILD_ONLY_SECRET"},
	}
	if err := pm.Save(); err != nil {
		t.Fatal(err)
	}
	if err := cm.Save(); err != nil {
		t.Fatal(err)
	}

	// Supplying only CHILD_ONLY_SECRET reports that the primary sandbox needs PRIMARY_ONLY_SECRET.
	var pe *proto.Error
	if _, err := Resume(api.ResumeArgs{
		ID:      cID,
		Secrets: map[string]api.Secret{"CHILD_ONLY_SECRET": "child-val"},
	}); !errors.As(err, &pe) || pe.Code != "secrets_missing" || !strings.Contains(pe.Message, "primary-app") || !strings.Contains(pe.Message, "PRIMARY_ONLY_SECRET") {
		t.Fatalf("stopped primary resume err = %v, want secrets_missing naming primary-app and PRIMARY_ONLY_SECRET", err)
	}

	// wakeSandboxChildren must persist StateErrored (not StateStarting) when OpSpawn fails.
	cFailID := NewID()
	cFail := &Manifest{
		Schema: 1, ID: cFailID, Name: "child-fail", SandboxOf: pID, CreatedAt: now.Add(2 * time.Second),
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    "/work/app",
		Status: Status{State: StateStopped, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := cFail.Save(); err != nil {
		t.Fatal(err)
	}
	listenMockSupervisorSpawn(t, pID, &proto.Error{Code: "spawn_failed", Message: "boom"})
	wakeSandboxChildren(pID, "")
	reloaded, err := LoadManifest(cFailID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Status.State != StateErrored || !strings.Contains(reloaded.Status.Reason, "boom") {
		t.Fatalf("failed wake child state = %+v, want errored with boom", reloaded.Status)
	}
	// Child with exposed secrets was skipped rather than woken without secrets.
	reloadedSec, err := LoadManifest(cID)
	if err != nil {
		t.Fatal(err)
	}
	if reloadedSec.Status.State != StateStopped {
		t.Fatalf("secret-bearing child state after automatic wake = %q, want stopped", reloadedSec.Status.State)
	}
}

func TestStopChildAndSpawnSerialiseOnPrimaryLock(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	now := time.Now().UTC()
	pID, cID := NewID(), NewID()
	pm := &Manifest{
		Schema: 1, ID: pID, Name: "lock-primary", CreatedAt: now,
		Agent:  AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		Cwd:    "/work/app",
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	cm := &Manifest{
		Schema: 1, ID: cID, Name: "lock-child", SandboxOf: pID, CreatedAt: now.Add(time.Second),
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    "/work/app",
		Status: Status{State: StateWorking, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := pm.Save(); err != nil {
		t.Fatal(err)
	}
	if err := cm.Save(); err != nil {
		t.Fatal(err)
	}
	listenMockSupervisorSpawn(t, pID, nil)

	unlockPrimary, err := lockSession(pID)
	if err != nil {
		t.Fatalf("lockSession(primary): %v", err)
	}
	defer unlockPrimary()

	var pe *proto.Error
	if _, err := Stop(api.StopArgs{ID: cID}); !errors.As(err, &pe) || pe.Code != "busy" {
		t.Fatalf("Stop(child) while primary locked = %v, want busy", err)
	}
	reloadedPrimary, err := LoadManifest(pID)
	if err != nil {
		t.Fatal(err)
	}
	if reloadedPrimary.Status.State != StateWorking {
		t.Fatalf("primary state mutated while locked: %q", reloadedPrimary.Status.State)
	}

	if _, err := SpawnInSandbox(NewArgs{
		In:    pID,
		Agent: "shell",
		Argv:  []string{"/bin/sh"},
	}); !errors.As(err, &pe) || pe.Code != "busy" {
		t.Fatalf("SpawnInSandbox while primary locked = %v, want busy", err)
	}
}

func TestDiscardSavedMemoryPropagatesRemovalError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses 0500 directory permission checks")
	}
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	now := time.Now().UTC()
	pID := NewID()
	pm := &Manifest{
		Schema: 1, ID: pID, Name: "mem-discard", CreatedAt: now,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    "/work/app",
		Status: Status{State: StateStopped, Since: now, Source: "user", Reason: "stopped with memory kept"},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: "chv", MemoryKept: true},
	}
	if err := pm.Save(); err != nil {
		t.Fatal(err)
	}
	snapDir := paths.MemorySnapshotDir(pID)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "memory.snap"), []byte("snap"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(snapDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(snapDir, 0o700) })

	discarded, err := discardSavedMemoryIfPresent(pID, pm, nil)
	if err == nil || discarded {
		t.Fatalf("discardSavedMemoryIfPresent = (%v, %v), want (false, error)", discarded, err)
	}
	if _, err := Stop(api.StopArgs{ID: pID}); err == nil {
		t.Fatal("Stop succeeded despite snapshot removal failure")
	}
}

func TestDeleteSandboxChildrenHandlesReadOnlyAndPropagatesError(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))

	now := time.Now().UTC()
	pID, cID := NewID(), NewID()
	cm := &Manifest{
		Schema: 1, ID: cID, Name: "ro-child", SandboxOf: pID, CreatedAt: now,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    "/work/app",
		Status: Status{State: StateStopped, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := cm.Save(); err != nil {
		t.Fatal(err)
	}
	roDir := filepath.Join(paths.SessionDir(cID), "cache", "pkg")
	if err := os.MkdirAll(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(roDir, "mod"), []byte("x"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDir, 0o555); err != nil {
		t.Fatal(err)
	}

	deleted, err := deleteSandboxChildren(pID)
	if err != nil {
		t.Fatalf("deleteSandboxChildren(read-only child): %v", err)
	}
	if len(deleted) != 1 || deleted[0].ID != cID {
		t.Fatalf("deleted = %+v, want [%s]", deleted, cID)
	}
	if _, serr := os.Stat(paths.SessionDir(cID)); !os.IsNotExist(serr) {
		t.Fatalf("read-only child dir still exists: %v", serr)
	}

	if os.Geteuid() == 0 {
		return
	}
	// When parent sessions dir is read-only so removal fails, return an error
	// and do not emit session_removed.
	cFailID := NewID()
	cFail := &Manifest{
		Schema: 1, ID: cFailID, Name: "fail-child", SandboxOf: pID, CreatedAt: now,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:    "/work/app",
		Status: Status{State: StateStopped, Since: now},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := cFail.Save(); err != nil {
		t.Fatal(err)
	}
	sessionsDir := paths.SessionsDir()
	if err := os.Chmod(sessionsDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sessionsDir, 0o700) })

	deleted, err = deleteSandboxChildren(pID)
	if err == nil {
		t.Fatal("deleteSandboxChildren succeeded despite unwritable sessions dir")
	}
	if len(deleted) != 0 {
		t.Fatalf("deleted = %+v on error, want empty", deleted)
	}
	if evBytes, rerr := os.ReadFile(paths.EventsLog()); rerr == nil && strings.Contains(string(evBytes), cFailID) {
		t.Fatalf("events log recorded session_removed for undeleted child %s", cFailID)
	}
}

func TestDefaultChildNameUsesAgentTableMetadata(t *testing.T) {
	useTempHostDirs(t)
	primID := NewID()
	if got, err := defaultChildName("app", primID, "shell"); err != nil || got != "app-sh" {
		t.Errorf("defaultChildName(shell) = %q (%v), want app-sh", got, err)
	}
	if got, err := defaultChildName("app", primID, "claude"); err != nil || got != "app-claude" {
		t.Errorf("defaultChildName(claude) = %q (%v), want app-claude", got, err)
	}
	if got, err := defaultChildName("app", primID, ""); err != nil || got != "app-run" {
		t.Errorf("defaultChildName(empty) = %q (%v), want app-run", got, err)
	}
}

func TestBuildChildEnvMergesUserOverridesAndAgentSandboxEnv(t *testing.T) {
	codex, ok := agents.Find("codex")
	if !ok {
		t.Fatal("codex agent not found")
	}
	primary := &Manifest{
		ID:          "sbprm222",
		Name:        "primary-claude",
		HostName:    "box1",
		SandboxName: "primary-claude",
		Wall:        &WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	env, term := buildChildEnv(primary, NewArgs{
		Term: "xterm-256color",
		Env: map[string]string{
			"MY_FLAG":            "enabled",
			"NO_UPDATE_NOTIFIER": "override",
			"BROWSER":            "/bin/evil",
			brand.Env("AGENT"):   "spoofed",
			brand.Env("SESSION"): "spoofed",
		},
	}, "sbchd333", "codex", "box1", "primary-claude", codex, false)
	if term != "xterm-256color" {
		t.Fatalf("term = %q, want xterm-256color", term)
	}
	m := map[string]string{}
	for _, kv := range env {
		if k, v, cut := strings.Cut(kv, "="); cut {
			m[k] = v
		}
	}
	if m["MY_FLAG"] != "enabled" {
		t.Errorf("MY_FLAG = %q, want enabled", m["MY_FLAG"])
	}
	if m["NO_UPDATE_NOTIFIER"] != "override" {
		t.Errorf("NO_UPDATE_NOTIFIER = %q, want user override", m["NO_UPDATE_NOTIFIER"])
	}
	if m[brand.Env("AGENT")] != "codex" {
		t.Errorf("AGENT = %q, want codex", m[brand.Env("AGENT")])
	}
	if m[brand.Env("SESSION")] != "sbchd333" {
		t.Errorf("SESSION = %q, want sbchd333", m[brand.Env("SESSION")])
	}
	if m[brand.Env("SANDBOX")] != "primary-claude" {
		t.Errorf("SANDBOX = %q, want primary-claude", m[brand.Env("SANDBOX")])
	}
	if m[brand.Env("HOST")] != "box1" {
		t.Errorf("HOST = %q, want box1", m[brand.Env("HOST")])
	}
	if m["BROWSER"] == "/bin/evil" || m["BROWSER"] == "" {
		t.Errorf("BROWSER = %q, want sandbox browser helper path", m["BROWSER"])
	}

	// Without user override, codex's SandboxEnv default is present in walled mode
	// and omitted in wall-none mode.
	walledEnv, _ := buildChildEnv(primary, NewArgs{Term: "xterm-256color"}, "sbchd444", "codex", "box1", "primary-claude", codex, false)
	if !slices.Contains(walledEnv, "NO_UPDATE_NOTIFIER=1") {
		t.Errorf("walled child env missing codex SandboxEnv NO_UPDATE_NOTIFIER=1: %v", walledEnv)
	}
	nonePrimary := &Manifest{
		ID:          "sbprm333",
		Name:        "unwalled",
		HostName:    "box1",
		SandboxName: "unwalled",
		Wall:        &WallRecord{Level: api.LevelNone, Driver: api.LevelNone},
	}
	noneEnv, _ := buildChildEnv(nonePrimary, NewArgs{Term: "xterm-256color", Env: map[string]string{"FOO": "bar"}}, "sbchd555", "codex", "box1", "unwalled", codex, false)
	if slices.Contains(noneEnv, "NO_UPDATE_NOTIFIER=1") {
		t.Errorf("wall-none child env unexpectedly set NO_UPDATE_NOTIFIER=1: %v", noneEnv)
	}
	if !slices.Contains(noneEnv, "FOO=bar") {
		t.Errorf("wall-none child env missing FOO=bar: %v", noneEnv)
	}
}
