package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"sync"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestWallReadsRaceFreeWithPolicyAndExtraAgentUpdates(t *testing.T) {
	tmp := testhome.TempDir(t, "wl-")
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
		Name:   "wall-race",
		Agent:  host.AgentInfo{Kind: "claude"},
		Layers: []api.Layer{{Kind: api.LayerSession}},
		Wall: &host.WallRecord{
			Level:          api.LevelProcess,
			Driver:         "process",
			ClassifierKey:  "CLS_KEY",
			ExposedSecrets: []string{"EXP_KEY"},
			BoundSecrets:   []api.SecretBind{{Name: "API_KEY", Hosts: []string{"api.example.com"}}},
		},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	s := &Supervisor{id: id, m: m, portGrants: map[int]*portGrant{}}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 50 {
			s.mu.Lock()
			cp := snapshotManifest(s.m)
			s.mu.Unlock()
			_ = s.commitManifestPolicy(&cp)
			s.recordExtraAgent("codex")
		}
	}()
	go func() {
		defer wg.Done()
		for range 50 {
			_ = s.isWallNone()
			_ = s.gatewayRoutes()
			_ = s.boundSecretMap()
			_ = s.classifierKeyName()
			_ = s.isExposedSecret("EXP_KEY")
			_, _, _ = s.hostSubscriptionCredential()
			_, _, _, _ = s.gatewayStartSettingsFor("claude")
			_, _, _, _ = s.gatewayStartSettingsFor("codex")
		}
	}()
	wg.Wait()
}

func TestInitEgressHandlesNilWallWithCustomStarter(t *testing.T) {
	c1, c2 := net.Pipe()
	go func() {
		sess := link.New(c2, link.Guest, link.Options{})
		defer sess.Close()
		ctl, err := sess.Accept(context.Background())
		if err != nil {
			return
		}
		defer ctl.Close()
		rd := bufio.NewReader(ctl)
		w := proto.NewWriter(ctl)
		for {
			f, err := proto.Read(rd)
			if err != nil {
				return
			}
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) == nil && req.Op == "init" {
				res, _ := json.Marshal(egress.InitResult{CACertPEM: "stub-ca"})
				_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			}
		}
	}()

	s := &Supervisor{
		id: host.NewID(),
		m: &host.Manifest{
			Schema: 1,
			ID:     host.NewID(),
			Agent:  host.AgentInfo{Kind: "shell"},
			Wall:   nil,
		},
		opt: Options{
			EgressStarter: func(ctx context.Context, _ string, args egress.StartArgs, sink egress.AuditSink) (*egress.Client, func(), error) {
				cl, err := egress.NewClient(ctx, c1, args, sink)
				if err != nil {
					return nil, nil, err
				}
				return cl, func() { _ = cl.Close() }, nil
			},
		},
	}
	t.Cleanup(func() {
		if s.egressStop != nil {
			s.egressStop()
		}
	})
	if err := s.initEgress(); err != nil {
		t.Fatalf("initEgress with nil Wall: %v", err)
	}
	if s.egress == nil {
		t.Fatalf("expected egress client to be initialized")
	}
}
