package supervisor_test

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supervisor"
)

func TestDiskMaxStopsSandboxWithDiskFull(t *testing.T) {
	hosttest.New(t)
	id := "disk2345"
	seedWalledManifest(t, id, "shell")
	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	m.Limits.DiskMax = 1024 // 1 KiB cap
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	bigFile := filepath.Join(paths.SessionDir(id), "big.bin")
	if err := os.WriteFile(bigFile, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}

	sb := newFakeSandbox(t)
	done := runSupervisorBG(t, id, sb, supervisor.Options{
		HeartbeatTimeout:  5 * time.Second,
		TickInterval:      50 * time.Millisecond,
		StopGrace:         100 * time.Millisecond,
		DiskCheckInterval: 50 * time.Millisecond,
		DiskUsageFunc:     func(string) (int64, int64, bool) { return 50 << 30, 100 << 30, true },
	})
	startFakeGuestLink(t, sb)

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunWith returned error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("supervisor did not stop on disk_max breach")
	}

	aud, err := os.ReadFile(paths.AuditLog(id))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !strings.Contains(string(aud), `"event":"disk_full"`) {
		t.Errorf("audit log missing disk_full event:\n%s", aud)
	}
}

func TestLowFreeSpaceStopsSandboxWithDiskFull(t *testing.T) {
	hosttest.New(t)
	id := "free2345"
	seedWalledManifest(t, id, "shell")

	sb := newFakeSandbox(t)
	done := runSupervisorBG(t, id, sb, supervisor.Options{
		HeartbeatTimeout:  5 * time.Second,
		TickInterval:      50 * time.Millisecond,
		StopGrace:         100 * time.Millisecond,
		DiskCheckInterval: 50 * time.Millisecond,
		// 4% free (< 5% threshold).
		DiskUsageFunc: func(string) (int64, int64, bool) { return 4 << 30, 100 << 30, true },
	})
	startFakeGuestLink(t, sb)

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunWith returned error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("supervisor did not stop on <5% host free space")
	}

	aud, err := os.ReadFile(paths.AuditLog(id))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !strings.Contains(string(aud), `"event":"disk_full"`) || !strings.Contains(string(aud), "4% free space (below 5%)") {
		t.Errorf("audit log missing 4%% disk_full event:\n%s", aud)
	}
	supLog, err := os.ReadFile(paths.SupervisorLog(id))
	if err != nil {
		t.Fatalf("read supervisor log: %v", err)
	}
	if !strings.Contains(string(supLog), "level=WARN") || !strings.Contains(string(supLog), "stopping sandbox: disk_full") || !strings.Contains(string(supLog), "4% free space (below 5%)") {
		t.Errorf("supervisor log missing disk_full warning:\n%s", supLog)
	}
	m, err := host.LoadManifest(id)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	if m.Status.State != host.StateStopped || !strings.Contains(m.Status.Reason, "disk_full") || !strings.Contains(m.Status.Reason, "4% free space") {
		t.Errorf("manifest status = %+v, want StateStopped with disk_full 4%% reason", m.Status)
	}
	// Verify harness failure formatter surfaces the disk_full reason instead of a generic EOF.
	gotMsg := formatSupervisorErr(id, "read hello", io.EOF)
	if !strings.Contains(gotMsg, "disk_full") || !strings.Contains(gotMsg, "4% free space") {
		t.Errorf("formatSupervisorErr = %q, want disk_full 4%% reason instead of generic EOF", gotMsg)
	}
}

func TestDefaultTestHarnessShieldsAgainstLowHostDisk(t *testing.T) {
	hosttest.New(t)
	if supervisor.DefaultDiskUsageFunc == nil {
		t.Fatal("hosttest did not install supervisor.DefaultDiskUsageFunc")
	}
	avail, total, ok := supervisor.DefaultDiskUsageFunc(t.TempDir())
	if !ok || total <= 0 || avail*100 < total*5 {
		t.Fatalf("DefaultDiskUsageFunc returned (%d, %d, %v), want >= 5%% free", avail, total, ok)
	}

	// Even if DefaultDiskUsageFunc were forced to 4% free, runSupervisorBG sets
	// an abundant DiskUsageFunc when the caller leaves Options.DiskUsageFunc nil.
	old := supervisor.DefaultDiskUsageFunc
	supervisor.DefaultDiskUsageFunc = func(string) (int64, int64, bool) { return 4 << 30, 100 << 30, true }
	t.Cleanup(func() { supervisor.DefaultDiskUsageFunc = old })

	id := "shld2345"
	seedWalledManifest(t, id, "shell")
	sb := newFakeSandbox(t)
	done := runSupervisorBG(t, id, sb, supervisor.Options{
		HeartbeatTimeout:  5 * time.Second,
		TickInterval:      30 * time.Millisecond,
		DiskCheckInterval: 30 * time.Millisecond,
		StopGrace:         100 * time.Millisecond,
	})
	startFakeGuestLink(t, sb)

	select {
	case err := <-done:
		t.Fatalf("supervisor exited unexpectedly (disk_full=%q): %v", diskFullReason(id), err)
	case <-time.After(150 * time.Millisecond):
	}
	if reason := diskFullReason(id); reason != "" {
		t.Fatalf("harness-started supervisor tripped disk_full: %s", reason)
	}
}
