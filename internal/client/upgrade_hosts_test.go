package client

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

type upgradeProbeLifecycle struct {
	home    string
	state   string
	started atomic.Bool
}

func (l *upgradeProbeLifecycle) Start(context.Context) error {
	l.started.Store(true)
	return errors.New("should never wake during upgrade probe")
}
func (l *upgradeProbeLifecycle) Stop(context.Context) error    { return nil }
func (l *upgradeProbeLifecycle) Destroy(context.Context) error { return nil }
func (l *upgradeProbeLifecycle) Status(context.Context) (string, error) {
	if l.state != "" {
		return l.state, nil
	}
	return MachineRunning, nil
}
func (l *upgradeProbeLifecycle) Transport(context.Context, bool) (Transport, error) {
	return &upgradeLocalTransport{home: l.home}, nil
}

type upgradeLocalTransport struct{ home string }

func (tr *upgradeLocalTransport) Run(ctx context.Context, remote string, _ io.Reader) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", remote)
	cmd.Env = append(os.Environ(), "HOME="+tr.home)
	return cmd.Output()
}

func (tr *upgradeLocalTransport) Start(context.Context, string) (Proc, error) {
	return nil, errors.New("not implemented")
}

func (tr *upgradeLocalTransport) ReachHint() string { return "" }

func TestProbeHostsForUpgrade(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("POSIX shell host helper probe runs on Unix")
	}
	curHome := t.TempDir()
	oldHome := t.TempDir()
	preHome := t.TempDir()
	emptyHome := t.TempDir()

	writeFakeHelper := func(home, ver string) {
		dir := filepath.Join(home, ".local", "share", brand.Name, "bin", ver)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(dir, brand.HostBinary)
		if err := os.WriteFile(bin, []byte("#!/bin/sh\necho MUST_NOT_EXEC >&2; exit 99\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(ver, filepath.Join(home, ".local", "share", brand.Name, "bin", "current")); err != nil {
			t.Fatal(err)
		}
	}
	writeFakeHelper(curHome, "0.2.0-deadbeef")
	writeFakeHelper(oldHome, "0.1.3-cafe0001")
	writeFakeHelper(preHome, "0.2.0-rc.1-deadbeef")

	stoppedLC := &upgradeProbeLifecycle{home: t.TempDir(), state: MachineStopped}
	RegisterProvider("upg-cur-test", func(Host) (Lifecycle, error) { return &upgradeProbeLifecycle{home: curHome}, nil })
	RegisterProvider("upg-old-test", func(Host) (Lifecycle, error) { return &upgradeProbeLifecycle{home: oldHome}, nil })
	RegisterProvider("upg-pre-test", func(Host) (Lifecycle, error) { return &upgradeProbeLifecycle{home: preHome}, nil })
	RegisterProvider("upg-empty-test", func(Host) (Lifecycle, error) { return &upgradeProbeLifecycle{home: emptyHome}, nil })
	RegisterProvider("upg-stop-test", func(Host) (Lifecycle, error) { return stoppedLC, nil })

	hosts := []Host{
		{Name: "fresh", Machine: &Machine{Provider: "upg-cur-test", ID: "c1"}},
		{Name: "older", Machine: &Machine{Provider: "upg-old-test", ID: "o1"}},
		{Name: "prerelease", Machine: &Machine{Provider: "upg-pre-test", ID: "p1"}},
		{Name: "blank", Machine: &Machine{Provider: "upg-empty-test", ID: "e1"}},
		{Name: "asleep", Machine: &Machine{Provider: "upg-stop-test", ID: "s1"}},
	}

	// Exact helper check (post-upgrade or up-to-date).
	got := ProbeHostsForUpgrade(context.Background(), hosts, "0.2.0-deadbeef", "0.2.0")
	if len(got) != 5 {
		t.Fatalf("len = %d, want 5", len(got))
	}
	if got[0].Status != HostUpgradeCurrent || got[0].Installed != "0.2.0-deadbeef" {
		t.Errorf("fresh = %+v", got[0])
	}
	if got[1].Status != HostUpgradeOutdated || got[1].Installed != "0.1.3-cafe0001" || got[1].Command != brand.Name+" host upgrade older" {
		t.Errorf("older = %+v", got[1])
	}
	if got[2].Status != HostUpgradeOutdated || got[2].Installed != "0.2.0-rc.1-deadbeef" {
		t.Errorf("prerelease = %+v", got[2])
	}
	if got[3].Status != HostUpgradeMissing || got[3].Command != brand.Name+" host upgrade blank" {
		t.Errorf("blank = %+v", got[3])
	}
	if got[4].Status != HostUpgradeStopped {
		t.Errorf("asleep = %+v", got[4])
	}
	if stoppedLC.started.Load() {
		t.Error("ProbeHostsForUpgrade woke a stopped host")
	}

	// Prefix check (--dry-run before downloading): 0.2.0-deadbeef matches 0.2.0,
	// whereas 0.1.3-cafe0001 and prerelease 0.2.0-rc.1-deadbeef are both outdated.
	dry := ProbeHostsForUpgrade(context.Background(), hosts[:3], "", "0.2.0")
	if dry[0].Status != HostUpgradeCurrent || dry[1].Status != HostUpgradeOutdated || dry[2].Status != HostUpgradeOutdated {
		t.Errorf("dry-run probe = %+v", dry)
	}
}
