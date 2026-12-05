package supervisor_test

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/redact"
	"github.com/iamlakshya/simstim/internal/supervisor"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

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
