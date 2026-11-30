package supervisor_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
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
	"github.com/iamlakshya/simstim/internal/redact"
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
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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
			case "cancel_pause", "stop":
				_ = fg.ctlW.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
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
	case <-time.After(5 * time.Second):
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

func TestSupervisorStopKeepMemoryAndRestore(t *testing.T) {
	hosttest.New(t)
	id := "memp2345"
	seedMicroVMManifest(t, id, nil)

	sb1 := newFakeMemorySandbox(t)
	done1 := runSupervisorBG(t, id, sb1, supervisor.Options{
		HeartbeatTimeout: 5 * time.Second,
		TickInterval:     50 * time.Millisecond,
		StopGrace:        200 * time.Millisecond,
		DiskUsageFunc:    func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
	})
	fg1 := startFakeMemoryGuest(t, sb1.fakeSandbox, "start", guest.ResumedHolder{})
	hosttest.WaitFor(t, 5*time.Second, "supervisor 1 ready", func() bool {
		_, err := host.HolderRequest(id, "info", nil, time.Second)
		return err == nil
	})

	// Request stop --keep-memory over holder socket.
	raw, err := host.HolderRequest(id, api.OpStop, api.StopArgs{ID: id, KeepMemory: true}, 5*time.Second)
	if err != nil {
		t.Fatalf("stop --keep-memory request failed: %v", err)
	}
	if !strings.Contains(string(raw), `"memory_kept":true`) {
		t.Fatalf("unexpected stop reply: %s", raw)
	}

	select {
	case err := <-done1:
		if err != nil {
			t.Fatalf("RunWith 1 returned error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("supervisor 1 did not exit after pause with memory")
	}

	if !fg1.hasOp("prepare_pause") {
		t.Fatal("guest did not receive prepare_pause")
	}
	if sb1.pauseCalls.Load() != 1 || sb1.shutdownCalls.Load() != 1 {
		t.Fatalf("pauseCalls=%d shutdownCalls=%d, want 1,1", sb1.pauseCalls.Load(), sb1.shutdownCalls.Load())
	}
	if !host.HasMemorySnapshot(id) {
		t.Fatal("memory snapshot not installed on disk")
	}
	m1, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if m1.Status.State != host.StateStopped || m1.Wall == nil || !m1.Wall.MemoryKept {
		t.Fatalf("manifest after pause = %+v (wall=%+v), want stopped with MemoryKept=true", m1.Status, m1.Wall)
	}
	aud1, _ := os.ReadFile(paths.AuditLog(id))
	if !strings.Contains(string(aud1), `"event":"pause_memory"`) {
		t.Errorf("audit log missing pause_memory:\n%s", aud1)
	}

	// Restore in a fresh supervisor instance using RestoreMemory: true.
	sb2 := newFakeMemorySandbox(t)
	done2 := runSupervisorBG(t, id, sb2, supervisor.Options{
		HeartbeatTimeout: 5 * time.Second,
		TickInterval:     50 * time.Millisecond,
		StopGrace:        200 * time.Millisecond,
		RestoreMemory:    true,
		DiskUsageFunc:    func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
	})
	fg2 := startFakeMemoryGuest(t, sb2.fakeSandbox, "resume", guest.ResumedHolder{
		Session: id, HolderPID: 100, AgentPID: 777, Cols: 120, Rows: 40, Alive: true,
	})
	hosttest.WaitFor(t, 5*time.Second, "restored supervisor ready", func() bool {
		m, err := host.LoadManifest(id)
		return err == nil && m.Run.AgentPID == 777 && host.WasMemoryRestored(m)
	})
	if fg2.hasOp("start") {
		t.Fatal("restored supervisor unexpectedly called ctl start")
	}
	if host.HasMemorySnapshot(id) {
		t.Fatal("memory snapshot was not deleted after successful restore")
	}
	m2, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if m2.Wall == nil || m2.Wall.MemoryKept || m2.Term.Cols != 120 || m2.Term.Rows != 40 {
		t.Fatalf("restored manifest = %+v (wall=%+v)", m2, m2.Wall)
	}
	aud2, _ := os.ReadFile(paths.AuditLog(id))
	if !strings.Contains(string(aud2), `"event":"resume_memory"`) {
		t.Errorf("audit log missing resume_memory:\n%s", aud2)
	}

	_, _ = host.HolderRequest(id, api.OpStop, nil, 3*time.Second)
	<-done2
}

type redialingFakeMemorySandbox struct {
	*fakeMemorySandbox
	redialConn  net.Conn
	redialCalls atomic.Int32
}

func (r *redialingFakeMemorySandbox) RedialVsock(context.Context) (net.Conn, error) {
	r.redialCalls.Add(1)
	return r.redialConn, nil
}

func TestSupervisorMemoryRestoreRedialsAfterVsockReset(t *testing.T) {
	hosttest.New(t)
	id := "memv2345"
	seedMicroVMManifest(t, id, nil)

	stage := filepath.Join(paths.SessionDir(id), ".memory-tmp-reset")
	_ = os.MkdirAll(stage, 0o700)
	for _, f := range []string{"config.json", "state.json", "memory-ranges"} {
		_ = os.WriteFile(filepath.Join(stage, f), []byte("ok"), 0o600)
	}
	_ = host.InstallMemorySnapshot(id, stage, host.MemorySnapshotMeta{Driver: chv.DriverName, CPUs: 2, MemoryBytes: 512 << 20})

	// First vsock connection is closed immediately (simulating Firecracker TRANSPORT_RESET);
	// second connection delivered by RedialVsock serves ctl "resume" cleanly.
	sb1 := newFakeMemorySandbox(t)
	_ = sb1.guestConn.Close()
	sb2 := newFakeMemorySandbox(t)
	rsb := &redialingFakeMemorySandbox{fakeMemorySandbox: sb1, redialConn: sb2.hostConn}

	done := runSupervisorBG(t, id, rsb, supervisor.Options{
		HeartbeatTimeout: 5 * time.Second,
		TickInterval:     50 * time.Millisecond,
		StopGrace:        200 * time.Millisecond,
		RestoreMemory:    true,
		DiskUsageFunc:    func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
	})
	_ = startFakeMemoryGuest(t, sb2.fakeSandbox, "resume", guest.ResumedHolder{
		Session: id, HolderPID: 100, AgentPID: 888, Cols: 100, Rows: 30, Alive: true,
	})
	hosttest.WaitFor(t, 5*time.Second, "redialed restore ready", func() bool {
		m, err := host.LoadManifest(id)
		return err == nil && m.Run.AgentPID == 888 && host.WasMemoryRestored(m)
	})
	if rsb.redialCalls.Load() < 1 {
		t.Fatalf("expected at least 1 RedialVsock call, got %d", rsb.redialCalls.Load())
	}
	_, _ = host.HolderRequest(id, api.OpStop, nil, 3*time.Second)
	<-done
}

func TestSupervisorStopKeepMemoryFailureRollsBackAndLowDisk(t *testing.T) {
	hosttest.New(t)
	id := "memr2345"
	seedMicroVMManifest(t, id, nil)

	var freeBytes atomic.Int64
	freeBytes.Store(50 << 30)
	sb := newFakeMemorySandbox(t)
	sb.snapErr = errors.New("vmm snapshot I/O error")
	done := runSupervisorBG(t, id, sb, supervisor.Options{
		HeartbeatTimeout: 5 * time.Second,
		TickInterval:     50 * time.Millisecond,
		StopGrace:        200 * time.Millisecond,
		DiskUsageFunc:    func(string) (int64, int64, bool) { return freeBytes.Load(), 100 << 30, true },
	})
	fg := startFakeMemoryGuest(t, sb.fakeSandbox, "start", guest.ResumedHolder{})
	hosttest.WaitFor(t, 5*time.Second, "supervisor ready", func() bool {
		_, err := host.HolderRequest(id, "info", nil, time.Second)
		return err == nil
	})

	// 1. Snapshot failure rolls back VMM and guest FS, leaving session alive.
	_, err := host.HolderRequest(id, api.OpStop, api.StopArgs{ID: id, KeepMemory: true}, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "vmm snapshot I/O error") {
		t.Fatalf("expected snapshot failure error, got: %v", err)
	}
	if sb.resumeCalls.Load() != 1 || !fg.hasOp("cancel_pause") {
		t.Fatalf("expected ResumeVM (got %d) and cancel_pause (got %v)", sb.resumeCalls.Load(), fg.hasOp("cancel_pause"))
	}
	if host.HasMemorySnapshot(id) {
		t.Fatal("failed snapshot left memory snapshot on disk")
	}

	// 2. Low disk rejects --keep-memory before snapshotting, leaving session alive.
	sb.snapErr = nil
	freeBytes.Store(100 << 20) // < 512 MiB guest RAM
	_, err = host.HolderRequest(id, api.OpStop, api.StopArgs{ID: id, KeepMemory: true}, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "not enough free disk space") {
		t.Fatalf("expected disk_full error, got: %v", err)
	}
	if sb.pauseCalls.Load() != 1 {
		t.Fatalf("low disk should not invoke PauseAndSnapshot; pauseCalls=%d", sb.pauseCalls.Load())
	}

	// Session is still alive and responds to info.
	if _, err := host.HolderRequest(id, "info", nil, time.Second); err != nil {
		t.Fatalf("session died after failed keep-memory: %v", err)
	}
	_, _ = host.HolderRequest(id, api.OpStop, nil, 3*time.Second)
	<-done
}

func TestSupervisorMemoryRestoreFailureFallsBackToCold(t *testing.T) {
	hosttest.New(t)
	id := "memf2345"
	seedMicroVMManifest(t, id, nil)

	// Install a snapshot on disk so we verify fallback deletes it.
	stage := filepath.Join(paths.SessionDir(id), ".memory-tmp-corrupt")
	_ = os.MkdirAll(stage, 0o700)
	for _, f := range []string{"config.json", "state.json", "memory-ranges"} {
		_ = os.WriteFile(filepath.Join(stage, f), []byte("corrupt"), 0o600)
	}
	_ = host.InstallMemorySnapshot(id, stage, host.MemorySnapshotMeta{Driver: chv.DriverName, CPUs: 2, MemoryBytes: 512 << 20})

	badSB := newFakeMemorySandbox(t)
	badSB.startErr = errors.New("corrupt memory-ranges")
	coldSB := newFakeMemorySandbox(t)
	done := runSupervisorBG(t, id, badSB, supervisor.Options{
		HeartbeatTimeout: 5 * time.Second,
		TickInterval:     50 * time.Millisecond,
		StopGrace:        200 * time.Millisecond,
		RestoreMemory:    true,
		ColdSandbox:      func() (supervisor.Sandbox, error) { return coldSB, nil },
		DiskUsageFunc:    func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
	})
	_ = startFakeMemoryGuest(t, coldSB.fakeSandbox, "start", guest.ResumedHolder{})
	hosttest.WaitFor(t, 5*time.Second, "cold fallback ready", func() bool {
		_, err := host.HolderRequest(id, "info", nil, time.Second)
		return err == nil
	})
	if host.HasMemorySnapshot(id) {
		t.Fatal("corrupt snapshot was not removed during fallback")
	}
	aud, _ := os.ReadFile(paths.AuditLog(id))
	if !strings.Contains(string(aud), `"event":"resume_memory_fallback"`) {
		t.Errorf("audit log missing resume_memory_fallback:\n%s", aud)
	}
	_, _ = host.HolderRequest(id, api.OpStop, nil, 3*time.Second)
	<-done
}

func TestSupervisorIdleStopKeepsMemoryByDefaultAndRespectsOptOut(t *testing.T) {
	t.Run("microvm idle_stop keeps memory by default", func(t *testing.T) {
		hosttest.New(t)
		id := "idma2345"
		seedMicroVMManifest(t, id, nil)

		sb := newFakeMemorySandbox(t)
		done := runSupervisorBG(t, id, sb, supervisor.Options{
			HeartbeatTimeout: 5 * time.Second,
			TickInterval:     30 * time.Millisecond,
			StopGrace:        100 * time.Millisecond,
			IdleStop:         100 * time.Millisecond,
			DiskUsageFunc:    func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
		})
		fg := startFakeMemoryGuest(t, sb.fakeSandbox, "start", guest.ResumedHolder{})
		_ = fg.ctlW.WriteJSON(proto.TEvent, guest.Event{Type: "status", Session: id, State: host.StateIdle, Source: "hook"})
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("RunWith returned error: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("supervisor did not idle-pause with memory")
		}
		m, err := host.LoadManifest(id)
		if err != nil {
			t.Fatal(err)
		}
		if m.Status.State != host.StateStopped || m.Wall == nil || !m.Wall.MemoryKept || !host.HasMemorySnapshot(id) {
			t.Fatalf("manifest after idle pause = %+v (wall=%+v, hasSnap=%v)", m.Status, m.Wall, host.HasMemorySnapshot(id))
		}
		aud, _ := os.ReadFile(paths.AuditLog(id))
		if !strings.Contains(string(aud), `"event":"idle_pause_memory"`) {
			t.Errorf("audit log missing idle_pause_memory:\n%s", aud)
		}
	})

	t.Run("idle_keep_memory=false uses cold idle_stop", func(t *testing.T) {
		hosttest.New(t)
		id := "idm22345"
		off := false
		seedMicroVMManifest(t, id, &off)

		sb := newFakeMemorySandbox(t)
		done := runSupervisorBG(t, id, sb, supervisor.Options{
			HeartbeatTimeout: 5 * time.Second,
			TickInterval:     30 * time.Millisecond,
			StopGrace:        100 * time.Millisecond,
			IdleStop:         100 * time.Millisecond,
			DiskUsageFunc:    func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
		})
		fg := startFakeMemoryGuest(t, sb.fakeSandbox, "start", guest.ResumedHolder{})
		_ = fg.ctlW.WriteJSON(proto.TEvent, guest.Event{Type: "status", Session: id, State: host.StateIdle, Source: "hook"})
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("RunWith returned error: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("supervisor did not cold idle-stop")
		}
		if sb.pauseCalls.Load() != 0 || host.HasMemorySnapshot(id) {
			t.Fatalf("idle_keep_memory=false unexpectedly saved memory (pauseCalls=%d)", sb.pauseCalls.Load())
		}
		aud, _ := os.ReadFile(paths.AuditLog(id))
		if !strings.Contains(string(aud), `"event":"idle_stop"`) {
			t.Errorf("audit log missing idle_stop:\n%s", aud)
		}
	})

	t.Run("low disk falls back from idle memory pause to cold idle_stop", func(t *testing.T) {
		hosttest.New(t)
		id := "idm32345"
		seedMicroVMManifest(t, id, nil)

		sb := newFakeMemorySandbox(t)
		done := runSupervisorBG(t, id, sb, supervisor.Options{
			HeartbeatTimeout: 5 * time.Second,
			TickInterval:     30 * time.Millisecond,
			StopGrace:        100 * time.Millisecond,
			IdleStop:         100 * time.Millisecond,
			// 6% free (>5% disk_full floor) on a 5 GiB volume = ~307 MiB (< 512 MiB RAM).
			DiskUsageFunc: func(string) (int64, int64, bool) { return 307 << 20, 5 << 30, true },
		})
		fg := startFakeMemoryGuest(t, sb.fakeSandbox, "start", guest.ResumedHolder{})
		_ = fg.ctlW.WriteJSON(proto.TEvent, guest.Event{Type: "status", Session: id, State: host.StateIdle, Source: "hook"})
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("RunWith returned error: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("supervisor did not fall back to cold idle-stop")
		}
		if host.HasMemorySnapshot(id) {
			t.Fatal("low-disk idle fallback unexpectedly created a snapshot")
		}
		aud, _ := os.ReadFile(paths.AuditLog(id))
		if !strings.Contains(string(aud), `"event":"idle_stop"`) {
			t.Errorf("audit log missing cold idle_stop fallback:\n%s", aud)
		}
	})
}

func TestStoppedPullAndSFTPRefuseMemoryKeptMicroVM(t *testing.T) {
	hosttest.New(t)
	id := "mems2345"
	seedMicroVMManifest(t, id, nil)

	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	m.Status.State = host.StateStopped
	m.Wall.MemoryKept = true
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	origFactory := supervisor.BundleSandboxFactory
	var factoryCalls atomic.Int32
	supervisor.BundleSandboxFactory = func(*host.Manifest, string) (supervisor.Sandbox, error) {
		factoryCalls.Add(1)
		return nil, errors.New("unexpected temporary sandbox boot")
	}
	t.Cleanup(func() { supervisor.BundleSandboxFactory = origFactory })

	checkBoth := func(label string) {
		t.Helper()
		var pullBuf bytes.Buffer
		if err := supervisor.PullBundle(m, api.PullBundleArgs{}, &pullBuf); err != nil {
			t.Fatalf("%s: PullBundle returned error %v (expected JSON header error)", label, err)
		}
		var hdr api.PullBundleHeader
		if err := json.Unmarshal(bytes.TrimSpace(pullBuf.Bytes()), &hdr); err != nil || hdr.Error == nil || hdr.Error.Code != "memory_kept" || hdr.Error.Hint == "" {
			t.Fatalf("%s: PullBundle header = %+v (raw=%q err=%v), want memory_kept with hint", label, hdr, pullBuf.String(), err)
		}

		var sftpResp proto.Response
		var sftpOut bytes.Buffer
		handled := supervisor.ServeStoppedSFTP(m, 9, bufio.NewReader(bytes.NewReader(nil)), &sftpOut, func(r proto.Response) error {
			sftpResp = r
			return nil
		})
		if handled || sftpResp.OK || sftpResp.Error == nil || sftpResp.Error.Code != "memory_kept" || sftpResp.Error.Hint == "" {
			t.Fatalf("%s: ServeStoppedSFTP handled=%v resp=%+v, want false + memory_kept with hint", label, handled, sftpResp)
		}
		if factoryCalls.Load() != 0 {
			t.Fatalf("%s: BundleSandboxFactory was called %d times, want 0", label, factoryCalls.Load())
		}
	}

	checkBoth("MemoryKept flag set")

	// Also refuse when Wall.MemoryKept is false but a memory snapshot still exists on disk.
	stage := filepath.Join(paths.SessionDir(id), ".memory-tmp-sftp")
	_ = os.MkdirAll(stage, 0o700)
	for _, fn := range []string{"config.json", "state.json", "memory-ranges"} {
		_ = os.WriteFile(filepath.Join(stage, fn), []byte("ok"), 0o600)
	}
	if err := host.InstallMemorySnapshot(id, stage, host.MemorySnapshotMeta{Driver: chv.DriverName, CPUs: 2, MemoryBytes: 512 << 20}); err != nil {
		t.Fatal(err)
	}
	m.Wall.MemoryKept = false
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	checkBoth("snapshot directory present on disk")
}

type blockingStartSandbox struct {
	*fakeMemorySandbox
}

func (b *blockingStartSandbox) Start(ctx context.Context) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

type ctxCheckingSandbox struct {
	*fakeMemorySandbox
	sawValidCtx atomic.Bool
}

func (c *ctxCheckingSandbox) Start(ctx context.Context) (net.Conn, error) {
	if ctx.Err() == nil {
		if dl, ok := ctx.Deadline(); ok && dl.After(time.Now()) {
			c.sawValidCtx.Store(true)
		}
	}
	return c.fakeMemorySandbox.Start(ctx)
}

func TestSupervisorMemoryRestoreTimeoutFallsBackWithFreshBootBudget(t *testing.T) {
	hosttest.New(t)
	id := "memt2345"
	seedMicroVMManifest(t, id, nil)

	stage := filepath.Join(paths.SessionDir(id), ".memory-tmp-timeout")
	_ = os.MkdirAll(stage, 0o700)
	for _, fn := range []string{"config.json", "state.json", "memory-ranges"} {
		_ = os.WriteFile(filepath.Join(stage, fn), []byte("ok"), 0o600)
	}
	if err := host.InstallMemorySnapshot(id, stage, host.MemorySnapshotMeta{Driver: chv.DriverName, CPUs: 2, MemoryBytes: 512 << 20}); err != nil {
		t.Fatal(err)
	}

	hangSB := &blockingStartSandbox{fakeMemorySandbox: newFakeMemorySandbox(t)}
	coldSB := &ctxCheckingSandbox{fakeMemorySandbox: newFakeMemorySandbox(t)}
	done := runSupervisorBG(t, id, hangSB, supervisor.Options{
		BootTimeout:      120 * time.Millisecond,
		HeartbeatTimeout: 5 * time.Second,
		TickInterval:     50 * time.Millisecond,
		StopGrace:        200 * time.Millisecond,
		RestoreMemory:    true,
		ColdSandbox:      func() (supervisor.Sandbox, error) { return coldSB, nil },
		DiskUsageFunc:    func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
	})
	_ = startFakeMemoryGuest(t, coldSB.fakeSandbox, "start", guest.ResumedHolder{})
	hosttest.WaitFor(t, 5*time.Second, "cold fallback ready after restore timeout", func() bool {
		_, err := host.HolderRequest(id, "info", nil, time.Second)
		return err == nil
	})
	if !coldSB.sawValidCtx.Load() {
		t.Fatal("cold fallback did not receive a fresh non-expired boot context")
	}
	_, _ = host.HolderRequest(id, api.OpStop, nil, 3*time.Second)
	<-done
}

func TestSupervisorPauseSnapshotSuppressesHeartbeatDiskIdleAndMaxRun(t *testing.T) {
	hosttest.New(t)
	id := "memg2345"
	seedMicroVMManifest(t, id, nil)

	var duringSnap atomic.Bool
	sb := newFakeMemorySandbox(t)
	sb.onPauseSnap = func(context.Context) {
		duringSnap.Store(true)
		defer duringSnap.Store(false)
		time.Sleep(350 * time.Millisecond)
	}
	done := runSupervisorBG(t, id, sb, supervisor.Options{
		HeartbeatTimeout:  60 * time.Millisecond,
		TickInterval:      20 * time.Millisecond,
		DiskCheckInterval: 20 * time.Millisecond,
		IdleStop:          60 * time.Millisecond,
		MaxRun:            250 * time.Millisecond,
		StopGrace:         200 * time.Millisecond,
		DiskUsageFunc: func(string) (int64, int64, bool) {
			if duringSnap.Load() {
				// Simulate transient low free space while RAM is written; checkDisk must not race pause.
				return 1 << 30, 100 << 30, true
			}
			return 50 << 30, 100 << 30, true
		},
	})
	_ = startFakeMemoryGuest(t, sb.fakeSandbox, "start", guest.ResumedHolder{})
	hosttest.WaitFor(t, 5*time.Second, "supervisor ready", func() bool {
		_, err := host.HolderRequest(id, "info", nil, time.Second)
		return err == nil
	})

	raw, err := host.HolderRequest(id, api.OpStop, api.StopArgs{ID: id, KeepMemory: true}, 5*time.Second)
	if err != nil {
		t.Fatalf("stop --keep-memory failed: %v", err)
	}
	if !strings.Contains(string(raw), `"memory_kept":true`) {
		t.Fatalf("unexpected stop reply: %s", raw)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunWith returned error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("supervisor did not exit after pause")
	}

	m, err := host.LoadManifest(id)
	if err != nil || m.Wall == nil || !m.Wall.MemoryKept {
		t.Fatalf("manifest after slow pause = %+v (%v), want MemoryKept=true", m, err)
	}
	aud, _ := os.ReadFile(paths.AuditLog(id))
	if strings.Contains(string(aud), `"event":"link_silent"`) {
		t.Errorf("unexpected link_silent during PauseAndSnapshot:\n%s", aud)
	}
	if strings.Contains(string(aud), `"event":"disk_full"`) {
		t.Errorf("unexpected disk_full during PauseAndSnapshot:\n%s", aud)
	}
	if !strings.Contains(string(aud), `"event":"pause_memory"`) {
		t.Errorf("audit log missing pause_memory:\n%s", aud)
	}
}

func TestSupervisorMemoryRestorePreservesIdleStatusAndReTriggersIdleStop(t *testing.T) {
	hosttest.New(t)
	id := "memi2345"
	seedMicroVMManifest(t, id, nil)

	stage := filepath.Join(paths.SessionDir(id), ".memory-tmp-idle")
	_ = os.MkdirAll(stage, 0o700)
	for _, fn := range []string{"config.json", "state.json", "memory-ranges"} {
		_ = os.WriteFile(filepath.Join(stage, fn), []byte("ok"), 0o600)
	}
	if err := host.InstallMemorySnapshot(id, stage, host.MemorySnapshotMeta{Driver: chv.DriverName, CPUs: 2, MemoryBytes: 512 << 20}); err != nil {
		t.Fatal(err)
	}

	sb := newFakeMemorySandbox(t)
	done := runSupervisorBG(t, id, sb, supervisor.Options{
		HeartbeatTimeout: 5 * time.Second,
		TickInterval:     25 * time.Millisecond,
		IdleStop:         100 * time.Millisecond,
		StopGrace:        100 * time.Millisecond,
		RestoreMemory:    true,
		DiskUsageFunc:    func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
	})
	_ = startFakeMemoryGuest(t, sb.fakeSandbox, "resume", guest.ResumedHolder{
		Session:    id,
		HolderPID:  100,
		AgentPID:   777,
		Cols:       100,
		Rows:       30,
		Alive:      true,
		State:      host.StateIdle,
		Source:     "hook",
		FullScreen: true,
	})
	hosttest.WaitFor(t, 5*time.Second, "restored manifest preserves idle status", func() bool {
		m, err := host.LoadManifest(id)
		return err == nil && host.WasMemoryRestored(m) && m.Status.State == host.StateIdle &&
			m.Status.Source == "hook" && m.Status.FullScreen && m.Status.Claimed &&
			m.Guest != nil && m.Guest.State == host.StateIdle
	})

	// With StateIdle preserved (and no further guest status events), idle_stop must fire again.
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunWith returned error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("idle_stop did not fire again after restoring an idle session")
	}
	if sb.pauseCalls.Load() != 1 || !host.HasMemorySnapshot(id) {
		t.Fatalf("expected second idle memory pause; pauseCalls=%d hasSnap=%v", sb.pauseCalls.Load(), host.HasMemorySnapshot(id))
	}
}

func TestSupervisorMemoryRestoreFailureLogsRedactedStderrAndRecordsFallback(t *testing.T) {
	hosttest.New(t)
	id := "memr567a"
	seedMicroVMManifest(t, id, nil)

	// Register a session secret so we verify supervisor.log and manifest labels
	// redact both session secrets and built-in token shapes from VMM stderr.
	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	m.Secrets = []string{"TEST_RESTORE_SECRET"}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	const rawSecret = "super-secret-restore-token-99999"

	stage := filepath.Join(paths.SessionDir(id), ".memory-tmp-corrupt")
	_ = os.MkdirAll(stage, 0o700)
	for _, fn := range []string{"config.json", "state.json", "memory-ranges"} {
		_ = os.WriteFile(filepath.Join(stage, fn), []byte("corrupt"), 0o600)
	}
	if err := host.InstallMemorySnapshot(id, stage, host.MemorySnapshotMeta{Driver: chv.DriverName, CPUs: 2, MemoryBytes: 512 << 20}); err != nil {
		t.Fatal(err)
	}

	badSB := newFakeMemorySandbox(t)
	badSB.startErr = errors.New("sandbox_boot: the VMM exited or failed to boot (expected ident near " + rawSecret + "): the VMM exited before guest init answered. Try: run host doctor")
	badSB.stderrText = "cloud-hypervisor: ERROR VM Restore failed\nsecret leak: " + rawSecret + "\n5: expected ident at line 1 column 2"
	coldSB := newFakeMemorySandbox(t)

	done := runSupervisorBG(t, id, badSB, supervisor.Options{
		HeartbeatTimeout: 5 * time.Second,
		TickInterval:     50 * time.Millisecond,
		StopGrace:        200 * time.Millisecond,
		SecretsWait:      5 * time.Second,
		RestoreMemory:    true,
		ColdSandbox:      func() (supervisor.Sandbox, error) { return coldSB, nil },
		DiskUsageFunc:    func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
	})

	// Deliver the session secret to the supervisor before bootSandbox runs.
	hosttest.WaitFor(t, 5*time.Second, "supervisor socket ready for secrets", func() bool {
		_, err := host.HolderRequest(id, "secrets", host.SecretsPayload{Env: map[string]api.Secret{"TEST_RESTORE_SECRET": rawSecret}}, time.Second)
		return err == nil
	})

	_ = startFakeMemoryGuest(t, coldSB.fakeSandbox, "start", guest.ResumedHolder{})
	var loaded *host.Manifest
	hosttest.WaitFor(t, 5*time.Second, "cold fallback manifest saved", func() bool {
		mm, err := host.LoadManifest(id)
		if err == nil && mm.Run.AgentPID != 0 && host.MemoryFallbackReason(mm) != "" {
			loaded = mm
			return true
		}
		return false
	})

	fb := host.MemoryFallbackReason(loaded)
	if strings.Contains(fb, rawSecret) {
		t.Fatalf("manifest memory_fallback leaked secret: %q", fb)
	}
	if !strings.Contains(fb, "expected ident") || strings.Contains(fb, "Try:") {
		t.Fatalf("manifest memory_fallback = %q, want cleaned summary without Try hint", fb)
	}

	logRaw, err := os.ReadFile(paths.SupervisorLog(id))
	if err != nil {
		t.Fatalf("read supervisor.log: %v", err)
	}
	logText := string(logRaw)
	if strings.Contains(logText, rawSecret) {
		t.Fatalf("supervisor.log leaked raw secret:\n%s", logText)
	}
	if !strings.Contains(logText, "vmm_stderr=") || !strings.Contains(logText, "expected ident at line 1 column 2") {
		t.Fatalf("supervisor.log missing VMM stderr diagnostic:\n%s", logText)
	}
	if !strings.Contains(logText, redact.Placeholder) {
		t.Fatalf("supervisor.log missing %s marker:\n%s", redact.Placeholder, logText)
	}

	_, _ = host.HolderRequest(id, api.OpStop, nil, 3*time.Second)
	<-done
}

func TestSupervisorMemoryRestorePreservesErroredStatus(t *testing.T) {
	hosttest.New(t)
	id := "meme2345"
	seedMicroVMManifest(t, id, nil)

	stage := filepath.Join(paths.SessionDir(id), ".memory-tmp-err")
	_ = os.MkdirAll(stage, 0o700)
	for _, fn := range []string{"config.json", "state.json", "memory-ranges"} {
		_ = os.WriteFile(filepath.Join(stage, fn), []byte("ok"), 0o600)
	}
	if err := host.InstallMemorySnapshot(id, stage, host.MemorySnapshotMeta{Driver: chv.DriverName, CPUs: 2, MemoryBytes: 512 << 20}); err != nil {
		t.Fatal(err)
	}

	sb := newFakeMemorySandbox(t)
	done := runSupervisorBG(t, id, sb, supervisor.Options{
		HeartbeatTimeout: 5 * time.Second,
		TickInterval:     50 * time.Millisecond,
		StopGrace:        100 * time.Millisecond,
		RestoreMemory:    true,
		DiskUsageFunc:    func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
	})
	_ = startFakeMemoryGuest(t, sb.fakeSandbox, "resume", guest.ResumedHolder{
		Session:   id,
		HolderPID: 100,
		AgentPID:  889,
		Cols:      90,
		Rows:      28,
		Alive:     true,
		State:     api.StateErrored,
		Source:    "osc133",
		Reason:    "last command exited 2",
	})
	hosttest.WaitFor(t, 5*time.Second, "restored manifest preserves errored status", func() bool {
		m, err := host.LoadManifest(id)
		return err == nil && host.WasMemoryRestored(m) && m.Status.State == api.StateErrored &&
			m.Status.Source == "osc133" && m.Status.Reason == "last command exited 2" &&
			m.Guest != nil && m.Guest.State == api.StateErrored &&
			host.MemoryFallbackReason(m) == ""
	})
	_, _ = host.HolderRequest(id, api.OpStop, nil, 3*time.Second)
	<-done
}
