package supervisor_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

type fakeMemorySandbox struct {
	*fakeSandbox
	startErr       error
	stderrText     string
	snapErr        error
	onPauseSnap    func(ctx context.Context)
	pauseCalls     atomic.Int32
	resumeCalls    atomic.Int32
	shutdownCalls  atomic.Int32
	snapshotDriver string
}

func (f *fakeMemorySandbox) Stderr() string { return f.stderrText }

func newFakeMemorySandbox(t *testing.T) *fakeMemorySandbox {
	t.Helper()
	return &fakeMemorySandbox{
		fakeSandbox:    newFakeSandbox(t),
		snapshotDriver: chv.DriverName,
	}
}

func (f *fakeMemorySandbox) Start(ctx context.Context) (net.Conn, error) {
	if f.startErr != nil {
		return nil, f.startErr
	}
	return f.fakeSandbox.Start(ctx)
}

func (f *fakeMemorySandbox) PauseAndSnapshot(ctx context.Context, destDir string) error {
	f.pauseCalls.Add(1)
	if f.onPauseSnap != nil {
		f.onPauseSnap(ctx)
	}
	if f.snapErr != nil {
		return f.snapErr
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}
	for _, name := range []string{"config.json", "state.json", "memory-ranges"} {
		if err := os.WriteFile(filepath.Join(destDir, name), []byte("snap-"+name), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeMemorySandbox) ResumeVM(context.Context) error {
	f.resumeCalls.Add(1)
	return nil
}

func (f *fakeMemorySandbox) ShutdownVMM(context.Context) error {
	f.shutdownCalls.Add(1)
	return f.Kill()
}

func (f *fakeMemorySandbox) SnapshotMeta(m *host.Manifest) host.MemorySnapshotMeta {
	return host.MemorySnapshotMeta{
		Version:     host.MemorySnapshotSchemaVersion,
		Driver:      f.snapshotDriver,
		CPUs:        m.Limits.CPUs,
		MemoryBytes: m.Limits.MemoryMax,
		VsockSocket: paths.VsockSocket(m.ID),
		PausedAt:    time.Now().UTC(),
	}
}

func seedMicroVMManifest(t *testing.T, id string, idleKeepMemory *bool) {
	t.Helper()
	seedWalledManifest(t, id, "shell")
	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	m.Limits.CPUs = 2
	m.Limits.MemoryMax = 512 << 20
	m.Wall = &host.WallRecord{
		Level:          api.LevelMicroVM,
		Driver:         chv.DriverName,
		Version:        "55.0",
		IdleKeepMemory: idleKeepMemory,
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
}

type fakeMemoryGuest struct {
	sess         *link.Session
	ctlW         *proto.Writer
	mu           sync.Mutex
	ops          []string
	resumeHolder guest.ResumedHolder
}

func startFakeMemoryGuest(t *testing.T, sb *fakeSandbox, expectFirstOp string, resumed guest.ResumedHolder) *fakeMemoryGuest {
	t.Helper()
	sess := link.New(sb.guestConn, link.Guest, link.Options{})
	t.Cleanup(func() { _ = sess.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), hosttest.DefaultWaitTimeout)
	defer cancel()
	ctl, err := sess.Accept(ctx)
	if err != nil {
		t.Fatalf("accept ctl: %v", err)
	}
	fg := &fakeMemoryGuest{
		sess:         sess,
		ctlW:         proto.NewWriter(ctl),
		resumeHolder: resumed,
	}
	r := bufio.NewReader(ctl)
	firstDone := make(chan string, 1)
	go func() {
		first := true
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
			fg.mu.Lock()
			fg.ops = append(fg.ops, req.Op)
			fg.mu.Unlock()
			if first {
				first = false
				firstDone <- req.Op
			}
			switch req.Op {
			case "start":
				res, _ := json.Marshal(guest.StartResp{HolderPID: 100, AgentPID: 555, Cols: 90, Rows: 30})
				_ = fg.ctlW.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			case "prepare_pause":
				res, _ := json.Marshal(guest.PauseResp{Frozen: true})
				_ = fg.ctlW.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			case "cancel_pause":
				_ = fg.ctlW.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
			case "stop":
				_ = fg.ctlW.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
				_ = ctl.Close()
				sb.exitGuest(supervisor.Exit{})
				return
			case "resume":
				res, _ := json.Marshal(guest.ResumeResp{Holders: []guest.ResumedHolder{fg.resumeHolder}})
				_ = fg.ctlW.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
			default:
				_ = fg.ctlW.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
			}
		}
	}()
	select {
	case op := <-firstDone:
		if expectFirstOp != "" && op != expectFirstOp {
			t.Fatalf("first ctl op = %q, want %q", op, expectFirstOp)
		}
	case <-time.After(hosttest.DefaultWaitTimeout):
		t.Fatalf("timed out waiting for first ctl op %q", expectFirstOp)
	}
	return fg
}

func (g *fakeMemoryGuest) hasOp(op string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, o := range g.ops {
		if o == op {
			return true
		}
	}
	return false
}
