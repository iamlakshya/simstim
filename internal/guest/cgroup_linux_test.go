//go:build linux

package guest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigureGuestCgroupsPropagatesLimitWriteErrors(t *testing.T) {
	meminfo := filepath.Join(t.TempDir(), "meminfo")
	if err := os.WriteFile(meminfo, []byte("MemTotal:        524288 kB\nMemAvailable:    400000 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		blockRel string
		wantSub  string
	}{
		{name: "init cgroup.procs", blockRel: filepath.Join("init", "cgroup.procs"), wantSub: "cgroup.procs"},
		{name: "agent memory.max", blockRel: filepath.Join("agent", "memory.max"), wantSub: "memory.max"},
		{name: "agent memory.high", blockRel: filepath.Join("agent", "memory.high"), wantSub: "memory.high"},
		{name: "agent pids.max", blockRel: filepath.Join("agent", "pids.max"), wantSub: "pids.max"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "cgroup.controllers"), []byte("memory pids\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			// Make the target control file a directory so os.WriteFile fails with EISDIR.
			if err := os.MkdirAll(filepath.Join(root, tc.blockRel), 0o700); err != nil {
				t.Fatal(err)
			}
			agentDir, err := configureGuestCgroups(root, meminfo, 1)
			if err == nil {
				t.Fatalf("configureGuestCgroups succeeded (agentDir=%q), want error for %s", agentDir, tc.blockRel)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("err = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}

	// Missing meminfo and meminfo without MemTotal must return an error instead
	// of leaving the agent cgroup without memory limits.
	noMemTotal := filepath.Join(t.TempDir(), "meminfo-empty")
	if err := os.WriteFile(noMemTotal, []byte("MemAvailable:    400000 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "missing meminfo", path: filepath.Join(t.TempDir(), "missing")},
		{name: "no MemTotal", path: noMemTotal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "cgroup.controllers"), []byte("memory\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := configureGuestCgroups(root, tc.path, 1); err == nil || !strings.Contains(err.Error(), "memory") {
				t.Fatalf("configureGuestCgroups(%s) = %v, want memory info error", tc.name, err)
			}
		})
	}
}

func TestStartAgentManagedCmdFailsAndReapsOnCgroupPlacementError(t *testing.T) {
	r := &runner{
		opts: RunOptions{
			MicroVM:        true,
			AgentCgroupDir: filepath.Join(t.TempDir(), "missing-cgroup"),
		},
		managed: map[int]struct{}{},
	}
	cmd, release, err := r.startAgentManagedCmd(func(int) (*exec.Cmd, func(), error) {
		return exec.CommandContext(t.Context(), "/bin/sh", "-c", "sleep 30"), nil, nil
	}, true, true)
	if err == nil || !strings.Contains(err.Error(), "cgroup") {
		if release != nil {
			release()
		}
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		t.Fatalf("startAgentManagedCmd with missing cgroup = %v, want cgroup placement error", err)
	}
	r.mu.Lock()
	remaining := len(r.managed)
	r.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("r.managed has %d entries after failed cgroup placement, want 0", remaining)
	}
}
