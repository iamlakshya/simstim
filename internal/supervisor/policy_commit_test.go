package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestCommitManifestPolicyPreservesUsageAndRuntimeWallFields(t *testing.T) {
	tmp := testhome.TempDir(t, "pc-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "st"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "dt"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "rn"))

	id := host.NewID()
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "policy-merge",
		Layers: []api.Layer{{Kind: api.LayerSession}},
		Usage:  &api.SessionUsage{Budget: 10000, Total: api.TokenUsage{InputTokens: 100}},
		Wall:   &host.WallRecord{Level: api.LevelProcess, Driver: "process", ModelBudget: 10000},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	s := &Supervisor{id: id, m: m, portGrants: map[int]*portGrant{}}

	// Snapshot before a simulated egress round trip.
	s.mu.Lock()
	cp := snapshotManifest(s.m)
	s.mu.Unlock()
	if _, _, err := host.ApplySessionRuleToManifest(&cp, api.PolicyAddArgs{Action: "allow", Door: "net", Target: "api.example.com"}); err != nil {
		t.Fatal(err)
	}
	// Simulate policy.replace changing budget to 20000 on cp.
	cp.Wall.ModelBudget = 20000
	cp.Usage.Budget = 20000

	// Concurrently, token usage and runtime Wall fields advance on the live manifest.
	s.handleEgressUsageAndBudget(egress.AuditEvent{
		Usage: &api.TokenUsage{Model: "m1", InputTokens: 500},
	})
	s.mu.Lock()
	wLive := *s.m.Wall
	wLive.CheckpointsOff = "ext4"
	wLive.ExtraAgents = []string{"codex"}
	wLive.Slot = "slot01"
	s.m.Wall = &wLive
	s.mu.Unlock()

	if err := s.commitManifestPolicy(&cp); err != nil {
		t.Fatalf("commitManifestPolicy: %v", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if got := s.m.Usage.Total.InputTokens; got != 600 {
		t.Fatalf("Usage.Total.InputTokens = %d, want 600 (live usage preserved)", got)
	}
	if got := s.m.Usage.Budget; got != 20000 {
		t.Fatalf("Usage.Budget = %d, want 20000 (policy budget applied)", got)
	}
	if s.m.Wall.CheckpointsOff != "ext4" {
		t.Fatalf("Wall.CheckpointsOff = %q, want ext4", s.m.Wall.CheckpointsOff)
	}
	if !slices.Equal(s.m.Wall.ExtraAgents, []string{"codex"}) {
		t.Fatalf("Wall.ExtraAgents = %v, want [codex]", s.m.Wall.ExtraAgents)
	}
	if s.m.Wall.Slot != "slot01" {
		t.Fatalf("Wall.Slot = %q, want slot01", s.m.Wall.Slot)
	}
}

func TestPolicyMutationsReportManifestSaveFailure(t *testing.T) {
	tmp := testhome.TempDir(t, "ps-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "st"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "dt"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "rn"))

	id := host.NewID()
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "policy-save-err",
		Layers: []api.Layer{{Kind: api.LayerSession}},
		Wall:   &host.WallRecord{Level: api.LevelProcess, Driver: "process"},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	// Replace manifest.json with a non-empty directory so atomic rename fails with EISDIR.
	mPath := paths.Manifest(id)
	if err := os.Remove(mPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(mPath, "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}

	s := &Supervisor{id: id, m: m, portGrants: map[int]*portGrant{}}

	// 1. policy.add must return save_failed and mark dirty for retry.
	var addBuf bytes.Buffer
	addArgs, _ := json.Marshal(api.PolicyAddArgs{Action: "deny", Door: "net", Target: "evil.example.com"})
	s.handlePolicyAdd(proto.NewWriter(&addBuf), proto.Request{ID: 1, Op: "policy.add", Args: addArgs})
	addResp := readSingleProtoResp(t, &addBuf)
	if addResp.OK || addResp.Error == nil || addResp.Error.Code != "save_failed" || addResp.Error.Hint == "" {
		t.Fatalf("handlePolicyAdd = %+v, want save_failed error with hint", addResp)
	}
	s.mu.Lock()
	dirty := s.dirty
	s.mu.Unlock()
	if !dirty {
		t.Fatalf("expected s.dirty=true after failed policy manifest save")
	}

	// 2. policy.rm must return save_failed too.
	var rmBuf bytes.Buffer
	rmArgs, _ := json.Marshal(api.PolicyRemoveArgs{Target: "evil.example.com"})
	s.handlePolicyRemove(proto.NewWriter(&rmBuf), proto.Request{ID: 2, Op: "policy.rm", Args: rmArgs})
	rmResp := readSingleProtoResp(t, &rmBuf)
	if rmResp.OK || rmResp.Error == nil || rmResp.Error.Code != "save_failed" {
		t.Fatalf("handlePolicyRemove = %+v, want save_failed error", rmResp)
	}

	// 3. policy.replace (lockdown toggle) must return save_failed too.
	lockOn := true
	var repBuf bytes.Buffer
	repArgs, _ := json.Marshal(api.PolicyReplaceArgs{Lockdown: &lockOn})
	s.handlePolicyReplace(proto.NewWriter(&repBuf), proto.Request{ID: 3, Op: "policy.replace", Args: repArgs})
	repResp := readSingleProtoResp(t, &repBuf)
	if repResp.OK || repResp.Error == nil || repResp.Error.Code != "save_failed" {
		t.Fatalf("handlePolicyReplace = %+v, want save_failed error", repResp)
	}
}

func TestPolicyReloadPreservesRuntimeWallResetsBudgetAlertsAndReportsSaveError(t *testing.T) {
	tmp := testhome.TempDir(t, "pr-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "st"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "dt"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "rn"))

	id := host.NewID()
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "policy-reload",
		Layers: []api.Layer{{Kind: api.LayerSession}},
		Usage:  &api.SessionUsage{Budget: 10000, Total: api.TokenUsage{TotalTokens: 10000}},
		Wall:   &host.WallRecord{Level: api.LevelProcess, Driver: "process", ModelBudget: 10000},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	supConn, egConn := net.Pipe()
	egCtx, egCancel := context.WithCancel(context.Background())
	egDone := make(chan error, 1)
	go func() { egDone <- egress.RunOnConn(egCtx, id, egConn, nil) }()
	startCtx, startCancel := context.WithTimeout(context.Background(), 5*time.Second)
	egClient, err := egress.NewClient(startCtx, supConn, egress.StartArgs{
		SessionID:  id,
		PolicyTOML: "[sandbox]\npreset = \"balanced\"\n",
	}, nil)
	startCancel()
	if err != nil {
		egCancel()
		t.Fatalf("egress.NewClient: %v", err)
	}
	t.Cleanup(func() {
		_ = egClient.Close()
		egCancel()
		_ = supConn.Close()
		_ = egConn.Close()
		<-egDone
	})

	s := &Supervisor{
		id:               id,
		m:                m,
		egress:           egClient,
		portGrants:       map[int]*portGrant{},
		budgetAlerted:    true,
		budgetAlertLimit: 10000,
	}

	// Simulate concurrent runtime Wall update before reload commits.
	s.mu.Lock()
	wLive := *s.m.Wall
	wLive.CheckpointsOff = "ext4"
	wLive.ExtraAgents = []string{"codex"}
	wLive.Slot = "slot02"
	s.m.Wall = &wLive
	s.mu.Unlock()

	// 1. Reload raising model_budget preserves runtime Wall fields and resets budget alerts.
	var okBuf bytes.Buffer
	okArgs, _ := json.Marshal(egress.ReloadArgs{
		PolicyTOML: "[sandbox]\npreset = \"balanced\"\n[network]\nmodel_budget = 25000\n",
	})
	s.handlePolicyReload(proto.NewWriter(&okBuf), proto.Request{ID: 1, Op: "policy.reload", Args: okArgs})
	okResp := readSingleProtoResp(t, &okBuf)
	if !okResp.OK {
		t.Fatalf("handlePolicyReload failed: %+v", okResp)
	}
	s.mu.Lock()
	if s.m.Wall.CheckpointsOff != "ext4" || !slices.Equal(s.m.Wall.ExtraAgents, []string{"codex"}) || s.m.Wall.Slot != "slot02" {
		s.mu.Unlock()
		t.Fatalf("handlePolicyReload clobbered runtime Wall fields: %+v", s.m.Wall)
	}
	if s.m.Usage == nil || s.m.Usage.Budget != 25000 || s.budgetAlerted || s.budgetAlertLimit != 0 {
		s.mu.Unlock()
		t.Fatalf("budget/alerts not updated: usage=%+v alerted=%v limit=%d", s.m.Usage, s.budgetAlerted, s.budgetAlertLimit)
	}
	// Also verify policy.replace via commitManifestPolicy resets budget alerts when budget increases.
	s.budgetAlerted = true
	s.budgetAlertLimit = 25000
	cp := snapshotManifest(s.m)
	s.mu.Unlock()
	wCP := *cp.Wall
	wCP.ModelBudget = 50000
	cp.Wall = &wCP
	if err := s.commitManifestPolicy(&cp); err != nil {
		t.Fatalf("commitManifestPolicy: %v", err)
	}
	s.mu.Lock()
	if s.budgetAlerted || s.budgetAlertLimit != 0 || s.m.Usage.Budget != 50000 {
		s.mu.Unlock()
		t.Fatalf("commitManifestPolicy did not reset budget alerts: usage=%+v alerted=%v limit=%d", s.m.Usage, s.budgetAlerted, s.budgetAlertLimit)
	}
	s.mu.Unlock()

	// 2. Replace manifest.json with a non-empty directory so save fails; policy.reload must return save_failed and set dirty.
	mPath := paths.Manifest(id)
	if err := os.Remove(mPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(mPath, "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.dirty = false
	s.mu.Unlock()

	var failBuf bytes.Buffer
	s.handlePolicyReload(proto.NewWriter(&failBuf), proto.Request{ID: 2, Op: "policy.reload", Args: okArgs})
	failResp := readSingleProtoResp(t, &failBuf)
	if failResp.OK || failResp.Error == nil || failResp.Error.Code != "save_failed" {
		t.Fatalf("handlePolicyReload on save error = %+v, want save_failed", failResp)
	}
	s.mu.Lock()
	dirty := s.dirty
	s.mu.Unlock()
	if !dirty {
		t.Fatal("expected s.dirty=true after failed policy.reload manifest save")
	}
}

func TestPolicyListPropagatesEnrichMergeError(t *testing.T) {
	m := &host.Manifest{
		Schema: 1,
		ID:     "pol-err1",
		Name:   "broken-layers",
		Wall:   &host.WallRecord{Level: api.LevelProcess, Driver: "process"},
		Layers: []api.Layer{
			{Kind: api.LayerAll, Lock: &api.Lock{Sandbox: &api.LayerSandbox{PackageManagers: "strict"}}},
			{Kind: api.LayerSession, Sandbox: &api.LayerSandbox{PackageManagers: "off"}},
		},
	}
	s := &Supervisor{id: m.ID, m: m, portGrants: map[int]*portGrant{}}

	var buf bytes.Buffer
	s.handlePolicyList(proto.NewWriter(&buf), proto.Request{ID: 1, Op: "policy.ls"})
	resp := readSingleProtoResp(t, &buf)
	if resp.OK || resp.Error == nil || resp.Error.Code != "policy_locked" {
		t.Fatalf("handlePolicyList on corrupt layers = %+v, want policy_locked error", resp)
	}
}

func TestPolicyAddRejectsUnsupportedLifetimeCombinations(t *testing.T) {
	s := setupPortGrantSupervisor(t)
	future := time.Now().Add(time.Hour)
	cases := []struct {
		name string
		args api.PolicyAddArgs
	}{
		{name: "port_expires", args: api.PolicyAddArgs{Action: "allow", Door: "port", Target: "8088", ExpiresAt: &future}},
		{name: "port_once", args: api.PolicyAddArgs{Action: "allow", Door: "port", Target: "8088", Once: true}},
		{name: "push_expires", args: api.PolicyAddArgs{Action: "allow", Door: "push", Target: "github.com/org/repo", ExpiresAt: &future}},
		{name: "deny_once", args: api.PolicyAddArgs{Action: "deny", Door: "net", Target: "evil.example", Once: true}},
		{name: "tools_expires", args: api.PolicyAddArgs{Action: "allow", Door: "net", Target: "api.anthropic.com", Tools: []string{"web_fetch"}, ExpiresAt: &future}},
		{name: "once_and_expires", args: api.PolicyAddArgs{Action: "allow", Door: "net", Target: "api.example.com", Once: true, ExpiresAt: &future}},
	}
	for i, tc := range cases {
		var buf bytes.Buffer
		raw, _ := json.Marshal(tc.args)
		s.handlePolicyAdd(proto.NewWriter(&buf), proto.Request{ID: uint64(i + 1), Op: "policy.add", Args: raw})
		resp := readSingleProtoResp(t, &buf)
		if resp.OK || resp.Error == nil || resp.Error.Code != "bad_request" {
			t.Fatalf("%s: handlePolicyAdd = %+v, want bad_request", tc.name, resp)
		}
		if _, _, err := host.ApplySessionRuleToManifest(s.m, tc.args); err == nil {
			t.Fatalf("%s: ApplySessionRuleToManifest succeeded, want error", tc.name)
		}
	}
	s.portMu.Lock()
	_, opened := s.portGrants[8088]
	s.portMu.Unlock()
	if opened {
		t.Fatal("port 8088 listener opened despite rejected temporary port grant")
	}
}

func TestPolicyRemovePropagatesNonNotFoundAndReplayErrors(t *testing.T) {
	s := setupPortGrantSupervisor(t)
	supConn, egConn := net.Pipe()
	egCtx, egCancel := context.WithCancel(context.Background())
	egDone := make(chan error, 1)
	go func() { egDone <- egress.RunOnConn(egCtx, s.id, egConn, nil) }()
	startCtx, startCancel := context.WithTimeout(context.Background(), 5*time.Second)
	egClient, err := egress.NewClient(startCtx, supConn, egress.StartArgs{
		SessionID:  s.id,
		PolicyTOML: "[sandbox]\npreset = \"balanced\"\n",
	}, nil)
	startCancel()
	if err != nil {
		egCancel()
		t.Fatalf("egress.NewClient: %v", err)
	}
	s.egress = egClient
	t.Cleanup(func() {
		_ = egClient.Close()
		egCancel()
		_ = supConn.Close()
		_ = egConn.Close()
		<-egDone
	})

	// 1. Empty target is a bad_request from RemoveSessionRuleFromManifest and must not fall through to egress.
	var emptyBuf bytes.Buffer
	emptyArgs, _ := json.Marshal(api.PolicyRemoveArgs{Target: ""})
	s.handlePolicyRemove(proto.NewWriter(&emptyBuf), proto.Request{ID: 1, Op: "policy.rm", Args: emptyArgs})
	emptyResp := readSingleProtoResp(t, &emptyBuf)
	if emptyResp.OK || emptyResp.Error == nil || emptyResp.Error.Code != "bad_request" {
		t.Fatalf("handlePolicyRemove(empty) = %+v, want bad_request", emptyResp)
	}

	// 2. replayTimedSessionGrants returns error when egress is closed (and initEgress propagates it).
	future := time.Now().Add(time.Hour)
	layers := []api.Layer{{
		Kind: api.LayerSession,
		Rules: []api.Rule{{
			Action:    "allow",
			Door:      string(api.DoorNet),
			Target:    "timed.example.com",
			Layer:     api.LayerSession,
			ExpiresAt: &future,
		}},
	}}
	_ = egClient.Close()
	_ = supConn.Close()
	if rerr := replayTimedSessionGrants(context.Background(), egClient, layers); rerr == nil {
		t.Fatal("replayTimedSessionGrants on closed egress returned nil, want error")
	}

	// 3. loadHostFeedBytes logs a warning when an existing feed file cannot be used.
	feedPath := paths.FeedFile()
	if err := os.MkdirAll(feedPath, 0o700); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	if got := loadHostFeedBytes(logger); got != nil {
		t.Fatalf("loadHostFeedBytes(dir) = %q, want nil", got)
	}
	if !strings.Contains(logBuf.String(), "host package feed") {
		t.Fatalf("expected warning log for unreadable/non-regular feed file, got %q", logBuf.String())
	}
}
