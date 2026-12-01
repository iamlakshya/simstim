package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

type stubFreezerSandbox struct{}

func (stubFreezerSandbox) Start(context.Context) (net.Conn, error)   { return nil, errors.New("unused") }
func (stubFreezerSandbox) Stop(context.Context, time.Duration) error { return nil }
func (stubFreezerSandbox) Kill() error                               { return nil }
func (stubFreezerSandbox) Wait() Exit                                { return Exit{} }
func (stubFreezerSandbox) Destroy() error                            { return nil }
func (stubFreezerSandbox) Freeze(context.Context) error              { return nil }
func (stubFreezerSandbox) Thaw() error                               { return nil }

func TestLegacyForkPreservesTimedGrantDeadlineAndDropsExpiredOrOnce(t *testing.T) {
	now := time.Now().UTC()
	future := now.Add(5 * time.Minute)
	past := now.Add(-1 * time.Minute)

	parent := &host.Manifest{
		Schema: 1,
		ID:     host.NewID(),
		Name:   "legacy-parent",
		Agent:  host.AgentInfo{Kind: "claude"},
		Wall: &host.WallRecord{
			Level:      api.LevelProcess,
			Driver:     "process",
			Preset:     "strict",
			PolicyTOML: "[sandbox]\npreset = \"strict\"\n",
		},
	}
	snap := api.PolicySnapshot{
		Rules: []api.PolicyRule{
			{Layer: "session", Action: "allow", Door: string(api.DoorNet), Target: "perm.example.com"},
			{Layer: "session", Action: "allow", Door: string(api.DoorNet), Target: "timed.example.com", ExpiresAt: &future},
			{Layer: "session", Action: "allow", Door: string(api.DoorNet), Target: "expired.example.com", ExpiresAt: &past},
			{Layer: "session", Action: "allow", Door: string(api.DoorNet), Target: "once.example.com", Once: 1},
		},
	}

	outTOML, layers, err := snapshotLegacyPolicyForFork(parent, snap, true, now)
	if err != nil {
		t.Fatalf("snapshotLegacyPolicyForFork: %v", err)
	}
	parsed, err := egress.ParsePolicy([]byte(outTOML))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	if !slices.Contains(parsed.Network.Allow, "perm.example.com") {
		t.Fatalf("static allow missing perm.example.com: %v", parsed.Network.Allow)
	}
	if slices.Contains(parsed.Network.Allow, "timed.example.com") {
		t.Fatalf("timed.example.com must not be flattened into permanent static Network.Allow: %v", parsed.Network.Allow)
	}
	if slices.Contains(parsed.Network.Allow, "expired.example.com") || slices.Contains(parsed.Network.Allow, "once.example.com") {
		t.Fatalf("expired/once rules leaked into static Network.Allow: %v", parsed.Network.Allow)
	}

	// Verify timed.example.com is preserved with its exact ExpiresAt in session layer.
	foundTimed := false
	for _, l := range layers {
		if l.Kind != api.LayerSession {
			continue
		}
		for _, r := range l.Rules {
			if r.Target == "expired.example.com" || r.Target == "once.example.com" {
				t.Fatalf("unexpected expired/once rule in session layer: %+v", r)
			}
			if r.Target == "timed.example.com" {
				if r.ExpiresAt == nil || !r.ExpiresAt.Equal(future) {
					t.Fatalf("timed rule lost ExpiresAt: got %+v, want %v", r.ExpiresAt, future)
				}
				foundTimed = true
			}
		}
	}
	if !foundTimed {
		t.Fatalf("timed.example.com missing from fork layers: %+v", layers)
	}
}

func TestProcessForkCopyObservesContextCancellation(t *testing.T) {
	s := &Supervisor{sb: stubFreezerSandbox{}}
	ctx, cancel := context.WithCancel(context.Background())
	thaw, onProgress, _, _, perr := s.freezeForFork(ctx, "process")
	defer thaw()
	if perr != nil {
		t.Fatalf("freezeForFork: %+v", perr)
	}
	if onProgress == nil {
		t.Fatalf("expected non-nil onProgress for process driver")
	}
	if err := onProgress(); err != nil {
		t.Fatalf("onProgress before cancel = %v, want nil", err)
	}
	cancel()
	if err := onProgress(); !errors.Is(err, context.Canceled) {
		t.Fatalf("onProgress after cancel = %v, want context.Canceled", err)
	}
}

func TestFailedSlotForkDestroysCopiedSlotDisks(t *testing.T) {
	tmp := testhome.TempDir(t, "ff-")
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "st"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "dt"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "rn"))

	parentID := host.NewID()
	child1 := host.NewID()
	child2 := host.NewID()
	if err := paths.EnsurePrivateDir(paths.SessionDir(parentID)); err != nil {
		t.Fatal(err)
	}

	var copied []string
	var destroyed []string
	restore := host.SetSeparateAccountsForTest(true, func(_ context.Context, reqLine []byte, _ io.Reader) (host.LauncherResp, error) {
		var req struct {
			Op      string `json:"op"`
			To      string `json:"to"`
			Session string `json:"session"`
		}
		_ = json.Unmarshal(reqLine, &req)
		switch req.Op {
		case "copy":
			if req.To == child1 {
				copied = append(copied, req.To)
				return host.LauncherResp{OK: true}, nil
			}
			return host.LauncherResp{OK: false, Error: "disk full on child 2"}, nil
		case "destroy":
			destroyed = append(destroyed, req.Session)
			return host.LauncherResp{OK: true}, nil
		}
		return host.LauncherResp{OK: true}, nil
	})
	defer restore()

	fx := newCheckpointTestFixture(t, 5, Options{})
	fx.s.id = parentID
	fx.s.m.ID = parentID
	fx.s.m.Wall.OwnAccount = true

	var respBuf bytes.Buffer
	args, _ := json.Marshal(host.ForkCopyRequest{Children: []string{child1, child2}})
	fx.s.handleForkCopy(proto.NewWriter(&respBuf), proto.Request{ID: 1, Op: "fork.copy", Args: args})
	resp := readSingleProtoResp(t, &respBuf)
	if resp.OK {
		t.Fatalf("expected fork.copy to fail on child 2")
	}
	if !slices.Equal(copied, []string{child1}) {
		t.Fatalf("copied = %v, want [%s]", copied, child1)
	}
	if !slices.Contains(destroyed, child1) {
		t.Fatalf("expected LauncherDestroy for child1=%s on failed slot fork, got %v", child1, destroyed)
	}
}
