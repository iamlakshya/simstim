package supervisor_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/version"
)

func TestSupervisorForkLayeredParentInheritsLocksProfilesAndActiveGrants(t *testing.T) {
	hosttest.New(t)

	parentID := "lypa2345"
	childID := "lych2345"
	now := time.Now().UTC()
	future := now.Add(30 * time.Minute)
	past := now.Add(-5 * time.Minute)

	parent := &host.Manifest{
		Schema:       1,
		ID:           parentID,
		Name:         "layered-src",
		CreatedAt:    now,
		HostVersion:  version.Version,
		RepoSections: []string{"github.com/org/repo"},
		Agent:        host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:          "/work",
		Term:         host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Limits:       host.Limits{MemoryMax: 1 << 30},
		Run:          host.Runtime{Socket: paths.Socket(parentID), BootID: host.BootID()},
		Status:       host.Status{State: host.StateStarting, Since: now},
		Wall: &host.WallRecord{
			Level:          api.LevelProcess,
			Driver:         "process",
			Version:        "test",
			WorkspaceHost:  paths.WorkDir(parentID),
			WorkspaceGuest: "/work",
			Profile:        "strict",
		},
		Layers: []api.Layer{
			{
				Kind: api.LayerAll,
				Lock: &api.Lock{Deny: []string{"locked.evil.example"}},
			},
			{
				Kind:    api.LayerProfile,
				Name:    "strict",
				Sandbox: &api.LayerSandbox{Preset: "locked"},
				Network: &api.LayerNetwork{Allow: []string{"profile.allowed.example"}},
			},
			{
				Kind: api.LayerSession,
				Rules: []api.Rule{
					{ID: "g111111", Action: "allow", Door: "net", Target: "persist.session.example", Layer: api.LayerSession},
					{ID: "g222222", Action: "allow", Door: "net", Target: "future.timed.example", Layer: api.LayerSession, ExpiresAt: &future},
					{ID: "g333333", Action: "allow", Door: "net", Target: "expired.timed.example", Layer: api.LayerSession, ExpiresAt: &past},
					{ID: "g444444", Action: "allow", Door: "net", Target: "once.only.example", Layer: api.LayerSession, Once: true},
				},
			},
		},
	}
	if err := paths.EnsurePrivateDir(paths.WorkDir(parentID)); err != nil {
		t.Fatal(err)
	}
	if err := parent.Save(); err != nil {
		t.Fatal(err)
	}

	inProcEgressStarter := func(ctx context.Context, id string, args egress.StartArgs, sink egress.AuditSink) (*egress.Client, func(), error) {
		supConn, egConn := net.Pipe()
		done := make(chan error, 1)
		egCtx := context.WithoutCancel(ctx)
		go func() { done <- egress.RunOnConn(egCtx, id, egConn, nil) }()
		cl, err := egress.NewClient(ctx, supConn, args, sink)
		if err != nil {
			_ = supConn.Close()
			_ = egConn.Close()
			return nil, nil, err
		}
		return cl, func() {
			_ = cl.Close()
			_ = supConn.Close()
			_ = egConn.Close()
			<-done
		}, nil
	}

	startFakeGuest := func(sb *fakeSandbox) {
		go func() {
			sess := link.New(sb.guestConn, link.Guest, link.Options{})
			defer sess.Close()
			ctl, err := sess.Accept(context.Background())
			if err != nil {
				return
			}
			defer ctl.Close()
			r := bufio.NewReader(ctl)
			w := proto.NewWriter(ctl)
			for {
				f, err := proto.Read(r)
				if err != nil {
					return
				}
				if f.Type != proto.TRequest {
					continue
				}
				var req proto.Request
				if json.Unmarshal(f.Payload, &req) != nil {
					continue
				}
				switch req.Op {
				case "start":
					res, _ := json.Marshal(guest.StartResp{HolderPID: 100, AgentPID: 101, Cols: 80, Rows: 24})
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
				case "stop":
					_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
					_ = sb.Kill()
					return
				}
			}
		}()
	}

	parentSB := newFakeSandbox(t)
	startFakeGuest(parentSB)
	parentEgressCh := make(chan *egress.Client, 1)
	parentSupDone := make(chan error, 1)
	go func() {
		parentSupDone <- runTestSupervisor(parentID, parentSB, supervisor.Options{
			EgressStarter: func(ctx context.Context, id string, args egress.StartArgs, sink egress.AuditSink) (*egress.Client, func(), error) {
				cl, stop, err := inProcEgressStarter(ctx, id, args, sink)
				if err == nil {
					parentEgressCh <- cl
				}
				return cl, stop, err
			},
		})
	}()
	waitForkSock(t, paths.Socket(parentID))
	defer func() {
		_, _ = host.HolderRequest(parentID, "stop", nil, 3*time.Second)
		<-parentSupDone
	}()
	var parentEgress *egress.Client
	select {
	case parentEgress = <-parentEgressCh:
	case <-time.After(5 * time.Second):
		t.Fatal("parent egress did not start")
	}

	// Add a live session grant and a live --once grant directly in the parent's egress.
	ectx, ecancel := context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := parentEgress.AllowWithOptions(ectx, egress.TargetArgs{Target: "live.hold.example"}); err != nil {
		ecancel()
		t.Fatalf("allow live.hold.example: %v", err)
	}
	if _, err := parentEgress.AllowWithOptions(ectx, egress.TargetArgs{Target: "live.once.example", Once: true}); err != nil {
		ecancel()
		t.Fatalf("allow live.once.example: %v", err)
	}
	ecancel()

	raw, err := host.HolderRequest(parentID, "fork.copy", host.ForkCopyRequest{Children: []string{childID}}, 5*time.Second)
	if err != nil {
		t.Fatalf("fork.copy: %v", err)
	}
	var copyResp host.ForkCopyResponse
	if err := json.Unmarshal(raw, &copyResp); err != nil || !copyResp.Copied || len(copyResp.Layers) == 0 {
		t.Fatalf("fork.copy resp = %s err=%v", string(raw), err)
	}

	// Build child manifest with returned layers and boot child supervisor via real initEgress().
	child := &host.Manifest{
		Schema:       1,
		ID:           childID,
		Name:         "layered-child",
		CreatedAt:    now,
		HostVersion:  version.Version,
		RepoSections: append([]string(nil), parent.RepoSections...),
		ForkOf:       parentID,
		ForkOfName:   parent.Name,
		Agent:        host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:          "/work",
		Term:         host.TermInfo{Term: "xterm-256color", Cols: 80, Rows: 24},
		Limits:       host.Limits{MemoryMax: 1 << 30},
		Run:          host.Runtime{Socket: paths.Socket(childID), BootID: host.BootID()},
		Status:       host.Status{State: host.StateStarting, Since: now},
		Wall: &host.WallRecord{
			Level:          api.LevelProcess,
			Driver:         "process",
			Version:        "test",
			WorkspaceHost:  paths.WorkDir(childID),
			WorkspaceGuest: "/work",
			Profile:        "strict",
		},
	}
	if err := host.ApplyForkPolicyLayers(child, copyResp.Layers); err != nil {
		t.Fatalf("ApplyForkPolicyLayers: %v", err)
	}
	if err := child.Save(); err != nil {
		t.Fatal(err)
	}

	childSB := newFakeSandbox(t)
	startFakeGuest(childSB)
	childSupDone := make(chan error, 1)
	go func() {
		childSupDone <- runTestSupervisor(childID, childSB, supervisor.Options{
			EgressStarter: inProcEgressStarter,
		})
	}()
	waitForkSock(t, paths.Socket(childID))
	defer func() {
		_, _ = host.HolderRequest(childID, "stop", nil, 3*time.Second)
		<-childSupDone
	}()

	polRaw, err := host.HolderRequest(childID, "policy.ls", nil, 5*time.Second)
	if err != nil {
		t.Fatalf("child policy.ls: %v", err)
	}
	var snap api.PolicySnapshot
	if err := json.Unmarshal(polRaw, &snap); err != nil {
		t.Fatalf("decode child policy snapshot: %v", err)
	}
	if snap.Preset != "locked" || snap.Profile != "strict" {
		t.Errorf("child preset=%q profile=%q, want locked/strict", snap.Preset, snap.Profile)
	}
	targets := map[string]api.PolicyRule{}
	for _, r := range snap.Rules {
		targets[r.Target] = r
	}
	for _, want := range []string{"locked.evil.example", "profile.allowed.example", "persist.session.example", "future.timed.example", "live.hold.example"} {
		if _, ok := targets[want]; !ok {
			t.Errorf("child live egress missing inherited rule %q; rules=%+v", want, snap.Rules)
		}
	}
	if r := targets["locked.evil.example"]; !strings.HasPrefix(r.Layer, "lock:") || r.Action != "deny" {
		t.Errorf("locked rule = %+v, want lock:* deny", r)
	}
	for _, forbid := range []string{"expired.timed.example", "once.only.example", "live.once.example"} {
		if _, ok := targets[forbid]; ok {
			t.Errorf("child live egress must not inherit %q; rules=%+v", forbid, snap.Rules)
		}
	}
}
