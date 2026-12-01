package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

// TestBuildStartReqPropagatesMirrorHomeError verifies Codex #1: when
// LoadMirrorHomeFiles fails, buildStartReq fails instead of sending empty
// HomeFiles alongside destructive HomeCleanDirs.
func TestBuildStartReqPropagatesMirrorHomeError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 000 does not block root reads")
	}
	home := testhome.TempDir(t, "mirr-")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	const id = "merr2345"
	mirrorDir := filepath.Join(paths.SessionDir(id), "mirror-home")
	if err := os.MkdirAll(mirrorDir, 0o700); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(mirrorDir, "settings.json")
	if err := os.WriteFile(unreadable, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unreadable, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })

	s := &Supervisor{
		id: id,
		m: &host.Manifest{
			ID:   id,
			Name: "mirror-err",
			Wall: &host.WallRecord{
				Level:           api.LevelProcess,
				Driver:          "process",
				MirrorCleanDirs: []string{".claude/commands"},
			},
		},
	}
	if _, err := s.buildStartReq(nil, nil); err == nil {
		t.Fatal("buildStartReq succeeded despite LoadMirrorHomeFiles error, want failure")
	} else if !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("buildStartReq error %q missing Try: hint", err.Error())
	}
}

type fakeProtoErrSandbox struct {
	op   string
	perr *proto.Error
}

func (f *fakeProtoErrSandbox) Start(ctx context.Context) (net.Conn, error) {
	supConn, guestConn := net.Pipe()
	bgCtx := context.WithoutCancel(ctx)
	go func() {
		sess := link.New(guestConn, link.Guest, link.Options{})
		defer func() { _ = sess.Close() }()
		ctl, err := sess.Accept(bgCtx)
		if err != nil {
			return
		}
		defer ctl.Close()
		r := bufio.NewReader(ctl)
		w := proto.NewWriter(ctl)
		fr, err := proto.Read(r)
		if err != nil {
			return
		}
		var req proto.Request
		_ = json.Unmarshal(fr.Payload, &req)
		if req.Op == f.op {
			_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: false, Error: f.perr})
		}
		<-sess.Done()
	}()
	return supConn, nil
}
func (*fakeProtoErrSandbox) Stop(context.Context, time.Duration) error { return nil }
func (*fakeProtoErrSandbox) Kill() error                               { return nil }
func (*fakeProtoErrSandbox) Destroy() error                            { return nil }
func (*fakeProtoErrSandbox) Wait() Exit                                { return Exit{} }

// TestBootSandboxAndResumePreserveProtoErrorHint verifies Codex #15: guest
// start and resume error replies return the cleaned *proto.Error intact with
// Code and Hint preserved.
func TestBootSandboxAndResumePreserveProtoErrorHint(t *testing.T) {
	home := testhome.TempDir(t, "perr-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	t.Run("start_error", func(t *testing.T) {
		const id = "stpe2345"
		m := &host.Manifest{Schema: 1, ID: id, Name: "stpe", Agent: host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}}}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
		aud, err := openAuditLog(paths.AuditLog(id))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = aud.Close() })
		s := &Supervisor{
			id:       id,
			opt:      Options{BootTimeout: 5 * time.Second}.withDefaults(),
			log:      slog.New(slog.DiscardHandler),
			audit:    aud,
			sb:       &fakeProtoErrSandbox{op: "start", perr: &proto.Error{Code: "custom_start", Message: "guest failed", Hint: "Inspect guest setup."}},
			m:        m,
			sessions: map[string]*sandboxSession{id: {id: id, m: m}},
			limiter:  newEventLimiter(100),
			pending:  map[uint64]ctlPending{},
			doneCh:   make(chan struct{}),
			ctlDone:  make(chan struct{}),
		}
		err = s.bootSandbox(nil, nil, false)
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "custom_start" || pe.Hint != "Inspect guest setup." {
			t.Fatalf("bootSandbox error = %#v, want *proto.Error{Code:custom_start, Hint:Inspect guest setup.}", err)
		}
		s.wg.Wait()
	})

	t.Run("resume_error", func(t *testing.T) {
		const id = "rspe2345"
		m := &host.Manifest{Schema: 1, ID: id, Name: "rspe", Agent: host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}}}
		if err := m.Save(); err != nil {
			t.Fatal(err)
		}
		aud, err := openAuditLog(paths.AuditLog(id))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = aud.Close() })
		sb := &fakeProtoErrSandbox{op: "resume", perr: &proto.Error{Code: "custom_resume", Message: "thaw failed", Hint: "Resume cold."}}
		s := &Supervisor{
			id:       id,
			opt:      Options{BootTimeout: 5 * time.Second}.withDefaults(),
			log:      slog.New(slog.DiscardHandler),
			audit:    aud,
			sb:       sb,
			m:        m,
			sessions: map[string]*sandboxSession{id: {id: id, m: m}},
			limiter:  newEventLimiter(100),
			pending:  map[uint64]ctlPending{},
			doneCh:   make(chan struct{}),
			ctlDone:  make(chan struct{}),
		}
		conn, err := sb.Start(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = s.connectAndResumeRestoredGuest(5*time.Second, conn, "")
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "custom_resume" || pe.Hint != "Resume cold." {
			t.Fatalf("connectAndResumeRestoredGuest error = %#v, want *proto.Error{Code:custom_resume, Hint:Resume cold.}", err)
		}
		_ = s.link.Close()
		s.closeAlerts()
		s.wg.Wait()
	})
}

// TestFinishMemoryResumeRegistersChildrenBeforeEarlyEventsAndSetsCtlPorts
// verifies Agy #4 and Codex #6: resumed children are registered before
// s.earlyEvents drains, s.guestCtlPorts becomes true, SSHConnections resets to
// 0, and child manifests persist via saveChild under saveMu.
func TestFinishMemoryResumeRegistersChildrenBeforeEarlyEventsAndSetsCtlPorts(t *testing.T) {
	home := testhome.TempDir(t, "mres-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	const primaryID = "mrpa2345"
	const childID = "mrca2345"
	now := time.Now().UTC()
	primaryM := &host.Manifest{
		Schema:         1,
		ID:             primaryID,
		Name:           "primary",
		CreatedAt:      now,
		Agent:          host.AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		SSHConnections: 3,
		Wall:           &host.WallRecord{Level: api.LevelMicroVM, Driver: "chv", MemoryKept: true},
	}
	childM := &host.Manifest{
		Schema:         1,
		ID:             childID,
		Name:           "child",
		SandboxOf:      primaryID,
		CreatedAt:      now,
		Agent:          host.AgentInfo{Kind: "claude", Argv: []string{"claude"}},
		SSHConnections: 2,
		Wall:           &host.WallRecord{Level: api.LevelMicroVM, Driver: "chv", MemoryKept: true},
	}
	if err := primaryM.Save(); err != nil {
		t.Fatal(err)
	}
	if err := childM.Save(); err != nil {
		t.Fatal(err)
	}
	aud, err := openAuditLog(paths.AuditLog(primaryID))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	sup := &Supervisor{
		id:       primaryID,
		log:      slog.New(slog.DiscardHandler),
		audit:    aud,
		m:        primaryM,
		sessions: map[string]*sandboxSession{primaryID: {id: primaryID, m: primaryM}},
		starting: true,
		earlyEvents: []guest.Event{
			{
				Type:     "agent_id",
				Session:  childID,
				AgentID:  "44444444-4444-4444-4444-444444444444",
				IDSource: "hook",
			},
		},
		conns:      map[net.Conn]struct{}{},
		doneCh:     make(chan struct{}),
		acceptDone: make(chan struct{}),
	}
	t.Cleanup(func() {
		sup.closeChildSockets()
	})

	holders := []guest.ResumedHolder{
		{Session: primaryID, AgentPID: 101, Cols: 90, Rows: 30, Alive: true, State: api.StateIdle, Source: "hooks"},
		{Session: childID, AgentPID: 202, Cols: 80, Rows: 24, Alive: true, State: api.StateWorking, Source: "hooks"},
	}
	// Hold saveMu to verify Codex #6: finishMemoryResume serialises child
	// manifest persistence through saveChild/saveMu rather than writing unlocked.
	sup.saveMu.Lock()
	resumeDone := make(chan struct{})
	go func() {
		defer close(resumeDone)
		sup.finishMemoryResume(holders[0], holders)
	}()
	select {
	case <-resumeDone:
		sup.saveMu.Unlock()
		t.Fatal("finishMemoryResume completed while saveMu was held (bypassed saveMu)")
	case <-time.After(50 * time.Millisecond):
	}
	sup.saveMu.Unlock()
	select {
	case <-resumeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("finishMemoryResume did not finish after releasing saveMu")
	}

	if !sup.guestCtlPorts {
		t.Fatal("finishMemoryResume left guestCtlPorts=false, want true")
	}
	if sup.m.SSHConnections != 0 {
		t.Fatalf("primary SSHConnections = %d, want 0", sup.m.SSHConnections)
	}
	reloadedChild, err := host.LoadManifest(childID)
	if err != nil {
		t.Fatal(err)
	}
	if reloadedChild.SSHConnections != 0 {
		t.Fatalf("child SSHConnections = %d, want 0", reloadedChild.SSHConnections)
	}
	if reloadedChild.Agent.AgentSessionID != "44444444-4444-4444-4444-444444444444" {
		t.Fatalf("early child event dropped during memory resume: AgentSessionID=%q", reloadedChild.Agent.AgentSessionID)
	}
}

// TestHandlePolicyReloadSyncsLayersAndSurvivesWake verifies Agy #3 / Codex #5:
// policy.reload serialises under policyMu, updates m.Layers and m.Policy on
// layered manifests, and survives RebuildPolicyTOML on wake.
func TestHandlePolicyReloadSyncsLayersAndSurvivesWake(t *testing.T) {
	home := testhome.TempDir(t, "prld-")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	const id = "prld2345"
	// Start an in-process egress process over a socketpair to verify live reload.
	supConn, egConn := net.Pipe()
	egDone := make(chan struct{})
	go func() {
		defer close(egDone)
		_ = egress.RunOnConn(context.Background(), id, egConn, nil)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	initTOML := "[sandbox]\npreset = \"locked\"\n[network]\nmodel_budget = 100\n"
	egClient, err := egress.NewClient(ctx, supConn, egress.StartArgs{
		Session:    "reload-test",
		SessionID:  id,
		Agent:      "claude",
		PolicyTOML: initTOML,
	}, nil)
	if err != nil {
		t.Fatalf("egress.NewClient: %v", err)
	}
	t.Cleanup(func() {
		_ = egClient.Close()
		<-egDone
	})

	initBudget := int64(100)
	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "reload-test",
		Agent:  host.AgentInfo{Kind: "claude"},
		Wall: &host.WallRecord{
			Level:       api.LevelProcess,
			Driver:      "process",
			Preset:      "locked",
			ModelBudget: 100,
			PolicyTOML:  initTOML,
		},
		Layers: []api.Layer{{
			Kind:    api.LayerAll,
			Sandbox: &api.LayerSandbox{Preset: "locked"},
			Network: &api.LayerNetwork{ModelBudget: &initBudget},
		}},
		Usage: &api.SessionUsage{
			Budget: 100,
			Total:  api.TokenUsage{TotalTokens: 120},
		},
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
		id:               id,
		log:              slog.New(slog.DiscardHandler),
		audit:            aud,
		egress:           egClient,
		m:                m,
		sessions:         map[string]*sandboxSession{id: {id: id, m: m}},
		budgetAlerted:    true,
		budgetAlertLimit: 100,
	}

	raw, _ := json.Marshal(egress.ReloadArgs{
		PolicyTOML: "[sandbox]\npreset = \"balanced\"\n[network]\nallow = [\"api.example.test\"]\nmodel_budget = 500\nupload_budget = \"32M\"\n",
	})
	// Hold policyMu to verify Agy #3 / Codex #5 serialization.
	sup.policyMu.Lock()
	var buf bytes.Buffer
	reloadDone := make(chan struct{})
	go func() {
		defer close(reloadDone)
		sup.handlePolicyReload(proto.NewWriter(&buf), proto.Request{ID: 1, Op: "policy.reload", Args: raw})
	}()
	select {
	case <-reloadDone:
		sup.policyMu.Unlock()
		t.Fatal("handlePolicyReload completed while policyMu was held")
	case <-time.After(50 * time.Millisecond):
	}
	sup.policyMu.Unlock()
	select {
	case <-reloadDone:
	case <-time.After(3 * time.Second):
		t.Fatal("handlePolicyReload did not finish after releasing policyMu")
	}
	resp := readSingleResp(t, &buf)
	if !resp.OK {
		t.Fatalf("policy.reload failed: %+v", resp.Error)
	}
	if sup.budgetAlerted {
		t.Fatal("budgetAlerted not reset after raising model_budget above usage")
	}

	reloaded, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Wall.Preset != "balanced" || reloaded.Wall.ModelBudget != 500 || reloaded.Wall.UploadBudget != "32M" {
		t.Fatalf("reloaded Wall = %+v, want balanced/500/32M", reloaded.Wall)
	}
	if reloaded.Policy == nil || reloaded.Policy.Sandbox.Preset != "balanced" {
		t.Fatalf("reloaded Policy not synchronized: %+v", reloaded.Policy)
	}
	rebuilt, err := host.RebuildPolicyTOML(reloaded)
	if err != nil {
		t.Fatalf("RebuildPolicyTOML after reload: %v", err)
	}
	if !strings.Contains(rebuilt, "api.example.test") || !strings.Contains(rebuilt, "model_budget = 500") {
		t.Fatalf("RebuildPolicyTOML after reload lost reloaded policy:\n%s", rebuilt)
	}
}
