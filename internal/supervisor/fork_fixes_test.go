package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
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
	thaw, onProgress, _, _, perr := s.freezeForFork(ctx, nil, "process")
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

func TestLegacyBaseLayersForForkPreservesLockClassifierAndPackageManagers(t *testing.T) {
	w := &host.WallRecord{
		Level:  api.LevelProcess,
		Driver: "process",
		Preset: "balanced",
		PolicyTOML: `
[sandbox]
preset = "balanced"
package_managers = "strict"

[network]
allow = ["api.example.com"]

[lock]
deny = ["blocked.example.com"]

[classifier]
judge = "anthropic"
model = "claude-haiku-4-5"
unsure = "deny"
`,
	}
	layers, ok := legacyBaseLayersForFork(w)
	if !ok || len(layers) != 1 {
		t.Fatalf("legacyBaseLayersForFork = (%+v, %v), want 1 layer", layers, ok)
	}
	l := layers[0]
	if l.Sandbox == nil || l.Sandbox.PackageManagers != "strict" {
		t.Fatalf("Sandbox = %+v, want PackageManagers=strict", l.Sandbox)
	}
	if l.Lock == nil || !slices.Contains(l.Lock.Deny, "blocked.example.com") {
		t.Fatalf("Lock = %+v, want deny blocked.example.com", l.Lock)
	}
	if l.Classifier == nil || l.Classifier.Judge != "anthropic" || l.Classifier.Model != "claude-haiku-4-5" || l.Classifier.Unsure != "deny" {
		t.Fatalf("Classifier = %+v, want anthropic/claude-haiku-4-5/deny", l.Classifier)
	}
}

func TestFailedSlotForkKeepsSessionDirAndSurfacesErrorWhenLauncherDestroyFails(t *testing.T) {
	fx := newCheckpointTestFixture(t, 5, Options{})
	parentID := host.NewID()
	child1 := host.NewID()
	child2 := host.NewID()
	fx.s.id = parentID
	fx.s.m.ID = parentID
	fx.s.m.Wall.OwnAccount = true

	for _, id := range []string{parentID, child1, child2} {
		if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(paths.Manifest(child1), []byte(`{"id":"`+child1+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var dirExistedAtDestroy bool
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
				return host.LauncherResp{OK: true}, nil
			}
			return host.LauncherResp{OK: false, Error: "disk full on child 2"}, nil
		case "destroy":
			if req.Session == child1 {
				_, statErr := os.Stat(paths.Manifest(child1))
				dirExistedAtDestroy = statErr == nil
				return host.LauncherResp{OK: false, Error: "launcher destroy busy"}, nil
			}
			return host.LauncherResp{OK: true}, nil
		}
		return host.LauncherResp{OK: true}, nil
	})
	defer restore()

	var respBuf bytes.Buffer
	args, _ := json.Marshal(host.ForkCopyRequest{Children: []string{child1, child2}})
	fx.s.handleForkCopy(proto.NewWriter(&respBuf), proto.Request{ID: 1, Op: "fork.copy", Args: args})
	resp := readSingleProtoResp(t, &respBuf)
	if resp.OK || resp.Error == nil || !strings.Contains(resp.Error.Message, "cleanup failed") {
		t.Fatalf("resp = %+v, want error mentioning cleanup failed", resp)
	}
	if !dirExistedAtDestroy {
		t.Fatal("child1 SessionDir was removed before LauncherDestroy was called")
	}
	if _, err := os.Stat(paths.Manifest(child1)); err != nil {
		t.Fatalf("child1 manifest was removed despite failed LauncherDestroy: %v", err)
	}
	if _, err := os.Stat(paths.SessionDir(child2)); !os.IsNotExist(err) {
		t.Fatalf("child2 SessionDir still exists after successful destroy: err=%v", err)
	}
}

func TestSnapshotPolicyForForkFailsClosedOnEgressSnapshotError(t *testing.T) {
	supConn, egConn := net.Pipe()
	egCtx, egCancel := context.WithCancel(context.Background())
	egDone := make(chan error, 1)
	go func() { egDone <- egress.RunOnConn(egCtx, "snaperr1", egConn, nil) }()
	startCtx, startCancel := context.WithTimeout(context.Background(), 5*time.Second)
	egClient, err := egress.NewClient(startCtx, supConn, egress.StartArgs{
		SessionID:  "snaperr1",
		PolicyTOML: "[sandbox]\npreset = \"balanced\"\n",
	}, nil)
	startCancel()
	if err != nil {
		egCancel()
		t.Fatalf("egress.NewClient: %v", err)
	}
	// Close egress immediately so PolicySnapshot fails.
	_ = egClient.Close()
	egCancel()
	_ = supConn.Close()
	_ = egConn.Close()
	<-egDone

	s := &Supervisor{egress: egClient}
	parent := &host.Manifest{
		ID:     "snaperr1",
		Layers: []api.Layer{{Kind: api.LayerSession}},
		Wall:   &host.WallRecord{Level: api.LevelProcess, Driver: "process", PolicyTOML: "[sandbox]\npreset = \"balanced\"\n"},
	}
	if _, _, err := s.snapshotPolicyForFork(context.Background(), parent); err == nil {
		t.Fatal("snapshotPolicyForFork succeeded when egress PolicySnapshot failed; want fail-closed error")
	}
}

func TestHandleForkCopyConnCancelsAndRollsBackOnPeerDisconnect(t *testing.T) {
	childID := host.NewID()
	copyStarted := make(chan struct{})
	copyCancelled := make(chan error, 1)

	fx := newCheckpointTestFixture(t, 5, Options{
		ForkCopyFunc: func(_ *host.Manifest, cid string, onProgress func() error) error {
			if err := paths.EnsurePrivateDir(paths.SessionDir(cid)); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(paths.SessionDir(cid), "partial.dat"), []byte("x"), 0o600); err != nil {
				return err
			}
			close(copyStarted)
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if err := onProgress(); err != nil {
					copyCancelled <- err
					return err
				}
				time.Sleep(5 * time.Millisecond)
			}
			return nil
		},
	})

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	args, _ := json.Marshal(host.ForkCopyRequest{Children: []string{childID}})

	done := make(chan struct{})
	go func() {
		defer close(done)
		fx.s.handleForkCopyConn(serverConn, bufio.NewReader(serverConn), proto.NewWriter(serverConn), proto.Request{
			ID:   1,
			Op:   "fork.copy",
			Args: args,
		})
	}()

	select {
	case <-copyStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("fork copy did not start")
	}

	// Simulate requester timeout/disconnect by closing the client end of the socket.
	_ = clientConn.Close()

	select {
	case err := <-copyCancelled:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("copy cancel err = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("closing peer conn did not cancel in-flight supervisor fork.copy")
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handleForkCopyConn did not exit after peer disconnect")
	}

	if _, err := os.Stat(paths.SessionDir(childID)); !os.IsNotExist(err) {
		t.Fatalf("supervisor did not roll back child dir %s after peer disconnect: err=%v", childID, err)
	}
}
