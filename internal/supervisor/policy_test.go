package supervisor_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestSupervisorPolicyPersistenceAcrossRestart(t *testing.T) {
	hosttest.New(t)
	id := "pol12345"
	now := time.Now().UTC()

	m := &host.Manifest{
		Schema:       1,
		ID:           id,
		Name:         "pol-test",
		CreatedAt:    now,
		HostVersion:  version.Version,
		Agent:        host.AgentInfo{Kind: "claude", Argv: []string{"/bin/sh"}},
		Cwd:          t.TempDir(),
		Env:          []string{"USER=agent"},
		Term:         host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Run:          host.Runtime{Socket: paths.Socket(id), BootID: host.BootID()},
		Status:       host.Status{State: host.StateStarting, Since: now},
		RepoSections: []string{"github.com/acme/api"},
		Wall: &host.WallRecord{
			Level: "process", Driver: "plain", Preset: "balanced",
			Profile: "review", Repo: "github.com/acme/api", Version: version.Version, At: now,
		},
		Layers: []api.Layer{
			{
				Kind:    api.LayerAll,
				Sandbox: &api.LayerSandbox{Preset: "balanced"},
				Network: &api.LayerNetwork{Deny: []string{"pastebin.com"}},
				Lock:    &api.Lock{Network: &api.LayerNetwork{Deny: []string{"evil.example"}}},
			},
			{
				Kind:    api.LayerRepo,
				Name:    "github.com/acme/api",
				Network: &api.LayerNetwork{Allow: []string{"api.acme.example"}},
			},
			{
				Kind:    api.LayerProfile,
				Name:    "review",
				Sandbox: &api.LayerSandbox{Preset: "locked"},
			},
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	// Start supervisor #1.
	sb1 := newFakeSandbox(t)
	done1 := make(chan error, 1)
	go func() {
		done1 <- supervisor.RunWith(id, sb1, supervisor.Options{})
		close(done1)
	}()
	startFakeGuestLink(t, sb1)
	hosttest.WaitFor(t, 5*time.Second, "supervisor 1 socket", func() bool {
		_, err := host.HolderRequest(id, "policy.ls", api.PolicyListArgs{ID: id}, time.Second)
		return err == nil
	})

	// Add a session allow rule live via policy.add.
	rawAdd, err := host.HolderRequest(id, "policy.add", api.PolicyAddArgs{
		ID:     id,
		Action: "allow",
		Door:   string(api.DoorNet),
		Target: "api.stripe.com",
		Source: "cli",
	}, 5*time.Second)
	if err != nil {
		t.Fatalf("policy.add: %v", err)
	}
	var addRes api.PolicyRuleResult
	if err := json.Unmarshal(rawAdd, &addRes); err != nil {
		t.Fatalf("unmarshal addRes: %v", err)
	}
	if addRes.Rule.ID == "" || addRes.Rule.Target != "api.stripe.com" {
		t.Fatalf("unexpected addRes: %+v", addRes)
	}

	// Allowing a locked host fails with policy_locked.
	if _, err := host.HolderRequest(id, "policy.add", api.PolicyAddArgs{
		ID:     id,
		Action: "allow",
		Door:   string(api.DoorNet),
		Target: "evil.example",
	}, 5*time.Second); err == nil {
		t.Fatal("expected policy_locked error for evil.example")
	} else {
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != "policy_locked" {
			t.Fatalf("locked add err = %T %v, want *proto.Error{Code: policy_locked}", err, err)
		}
	}

	// Snapshot policy.ls before restart.
	rawLs1, err := host.HolderRequest(id, "policy.ls", api.PolicyListArgs{ID: id}, 5*time.Second)
	if err != nil {
		t.Fatalf("policy.ls 1: %v", err)
	}
	var ls1 api.PolicySnapshot
	if err := json.Unmarshal(rawLs1, &ls1); err != nil {
		t.Fatal(err)
	}

	// Stop supervisor #1 cleanly.
	_, _ = host.HolderRequest(id, "stop", nil, 2*time.Second)
	_ = sb1.Kill()
	select {
	case <-done1:
	case <-time.After(5 * time.Second):
		t.Fatal("supervisor 1 did not stop")
	}

	// Start supervisor #2 from the saved trusted manifest (simulating restart).
	sb2 := newFakeSandbox(t)
	runSupervisorBG(t, id, sb2, supervisor.Options{})
	startFakeGuestLink(t, sb2)
	hosttest.WaitFor(t, 5*time.Second, "supervisor 2 socket", func() bool {
		_, err := host.HolderRequest(id, "policy.ls", api.PolicyListArgs{ID: id}, time.Second)
		return err == nil
	})

	// After restart, policy.ls returns the exact same rules, layers and locks.
	rawLs2, err := host.HolderRequest(id, "policy.ls", api.PolicyListArgs{ID: id}, 5*time.Second)
	if err != nil {
		t.Fatalf("policy.ls 2: %v", err)
	}
	var ls2 api.PolicySnapshot
	if err := json.Unmarshal(rawLs2, &ls2); err != nil {
		t.Fatal(err)
	}
	if ls2.Profile != "review" || ls2.Preset != "locked" || len(ls2.Rules) != len(ls1.Rules) {
		t.Fatalf("policy changed across supervisor restart:\nbefore=%+v\nafter =%+v", ls1, ls2)
	}
	foundSessionRule := false
	foundRepoRule := false
	for _, r := range ls2.Rules {
		if r.ID == addRes.Rule.ID && r.Layer == "session" && r.Target == "api.stripe.com" {
			foundSessionRule = true
		}
		if r.Layer == "repo:github.com/acme/api" && r.Target == "api.acme.example" {
			foundRepoRule = true
		}
	}
	if !foundSessionRule || !foundRepoRule {
		t.Fatalf("missing persisted rules after restart: rules=%+v", ls2.Rules)
	}

	// Remove the session rule by its deterministic ID.
	if _, err := host.HolderRequest(id, "policy.rm", api.PolicyRemoveArgs{
		ID:     id,
		Target: addRes.Rule.ID,
	}, 5*time.Second); err != nil {
		t.Fatalf("policy.rm: %v", err)
	}
	rawLs3, err := host.HolderRequest(id, "policy.ls", api.PolicyListArgs{ID: id}, 5*time.Second)
	if err != nil {
		t.Fatalf("policy.ls 3: %v", err)
	}
	var ls3 api.PolicySnapshot
	if err := json.Unmarshal(rawLs3, &ls3); err != nil {
		t.Fatal(err)
	}
	for _, r := range ls3.Rules {
		if r.ID == addRes.Rule.ID {
			t.Fatalf("removed rule %s still present after policy.rm", addRes.Rule.ID)
		}
	}

	// policy.check queries the supervisor (with manifest layer enrichment) and
	// applies refused ranges and gateway-only model host rules.
	checkCases := []struct {
		target     string
		wantAction string
		wantRule   string
		wantLayer  string
	}{
		{"169.254.169.254", "deny", "range", "built-in"},
		{"127.0.0.1", "deny", "range", "built-in"},
		{"api.anthropic.com", "deny", "gateway:api.anthropic.com", "built-in"},
		{"evil.example", "deny", "evil.example", "lock:all"},
		{"api.acme.example", "allow", "api.acme.example", "repo:github.com/acme/api"},
	}
	for _, tc := range checkCases {
		rawChk, err := host.HolderRequest(id, "policy.check", api.PolicyCheckArgs{
			ID:     id,
			Door:   string(api.DoorNet),
			Target: tc.target,
		}, 5*time.Second)
		if err != nil {
			t.Fatalf("policy.check(%s): %v", tc.target, err)
		}
		var dec api.PolicyDecision
		if err := json.Unmarshal(rawChk, &dec); err != nil {
			t.Fatalf("unmarshal policy.check(%s): %v", tc.target, err)
		}
		if dec.Action != tc.wantAction || dec.Rule != tc.wantRule || dec.Layer != tc.wantLayer {
			t.Errorf("policy.check(%s) = {action=%q rule=%q layer=%q}, want {action=%q rule=%q layer=%q}",
				tc.target, dec.Action, dec.Rule, dec.Layer, tc.wantAction, tc.wantRule, tc.wantLayer)
		}
	}
}
