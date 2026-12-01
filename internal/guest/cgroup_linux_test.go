//go:build linux

package guest

import (
	"os"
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
}
