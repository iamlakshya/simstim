//go:build unix

package host_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestInitialArgvPreservesUserCommandAcrossResume(t *testing.T) {
	hosttest.New(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "resumed.txt")
	userArgv := []string{"/bin/sh", "-c", "printf 'USER_CMD_RAN' > " + marker + "; sleep 30"}
	placeholder := []string{"/bin/sh", "-c", "exec sleep 86400"}

	info, err := host.New(host.NewArgs{
		Name:        "ci-run",
		Cwd:         dir,
		Argv:        userArgv,
		InitialArgv: placeholder,
	})
	if err != nil {
		t.Fatalf("New with InitialArgv: %v", err)
	}
	t.Cleanup(func() { _, _ = host.Delete(info.ID) })

	m, err := host.LoadManifest(info.ID)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if !slices.Equal(m.Agent.Argv, userArgv) {
		t.Fatalf("manifest Agent.Argv = %q, want user argv %q", m.Agent.Argv, userArgv)
	}
	if !slices.Equal(m.Agent.Command, userArgv) {
		t.Fatalf("manifest Agent.Command = %q, want user argv %q", m.Agent.Command, userArgv)
	}
	if !slices.Equal(m.Agent.LaunchArgv, placeholder) {
		t.Fatalf("manifest Agent.LaunchArgv = %q, want placeholder %q", m.Agent.LaunchArgv, placeholder)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("initial placeholder unexpectedly executed userArgv")
	}

	if _, err := host.Stop(api.StopArgs{ID: info.ID}); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if _, err := host.Resume(api.ResumeArgs{ID: info.ID}); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	resumed, err := host.LoadManifest(info.ID)
	if err != nil {
		t.Fatalf("LoadManifest after Resume: %v", err)
	}
	if len(resumed.Agent.LaunchArgv) != 0 {
		t.Fatalf("resumed Agent.LaunchArgv = %q, want cleared", resumed.Agent.LaunchArgv)
	}
	if !slices.Equal(resumed.Agent.Argv, userArgv) {
		t.Fatalf("resumed Agent.Argv = %q, want %q", resumed.Agent.Argv, userArgv)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b, rerr := os.ReadFile(marker); rerr == nil && string(b) == "USER_CMD_RAN" {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("resumed session did not execute user command (marker %s missing)", marker)
}

func TestInitialArgvLookPathChecksPlaceholderNotRelativeUserCmd(t *testing.T) {
	hosttest.New(t)
	dir := t.TempDir()
	info, err := host.New(host.NewArgs{
		Name:        "seed-run",
		Cwd:         dir,
		Argv:        []string{"./missing-yet.sh", "--flag"},
		InitialArgv: []string{"/bin/sh", "-c", "exec sleep 86400"},
		DeferStart:  true,
	})
	if err != nil {
		t.Fatalf("New with relative Argv and valid InitialArgv: %v", err)
	}
	t.Cleanup(func() { _, _ = host.Delete(info.ID) })

	m, err := host.LoadManifest(info.ID)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if !slices.Equal(m.Agent.Argv, []string{"./missing-yet.sh", "--flag"}) {
		t.Fatalf("manifest Agent.Argv = %q, want [./missing-yet.sh --flag]", m.Agent.Argv)
	}
}
