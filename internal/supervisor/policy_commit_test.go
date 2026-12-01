package supervisor

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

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
