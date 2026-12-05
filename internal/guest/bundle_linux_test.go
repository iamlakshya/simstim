//go:build linux

package guest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManagedGitDropsPrivilegesAndUsesCgroupInMicroVM(t *testing.T) {
	oldEUID := currentEUID
	currentEUID = func() int { return 0 }
	t.Cleanup(func() { currentEUID = oldEUID })

	cgDir := t.TempDir()
	r := &runner{
		runDir: t.TempDir(),
		opts: RunOptions{
			MicroVM:        true,
			AgentCgroupDir: cgDir,
		},
		managed: map[int]struct{}{},
	}

	cmd := r.buildManagedGitCmd(context.Background(), "/usr/bin/git", "/work", os.Environ(), 42, "status")
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.Credential == nil {
		t.Fatal("buildManagedGitCmd(MicroVM) did not drop credentials")
	}
	cred := cmd.SysProcAttr.Credential
	if cred.Uid != GuestAgentUID || cred.Gid != GuestAgentGID {
		t.Fatalf("Credential = %d:%d, want %d:%d", cred.Uid, cred.Gid, GuestAgentUID, GuestAgentGID)
	}
	if !cmd.SysProcAttr.Setpgid {
		t.Fatal("buildManagedGitCmd did not set Setpgid")
	}
	if !cmd.SysProcAttr.UseCgroupFD || cmd.SysProcAttr.CgroupFD != 42 {
		t.Fatalf("CgroupFD = (%v, %d), want (true, 42)", cmd.SysProcAttr.UseCgroupFD, cmd.SysProcAttr.CgroupFD)
	}

	// Simulate non-root EUID so git runs in the test's temp repo (even when
	// tests execute as uid 0 in a container) and verify fallback placement
	// writes the PID to agentCgroupDir/cgroup.procs.
	currentEUID = func() int { return GuestAgentUID }
	repoDir, _ := initBundleTestRepo(t, 64)
	if _, err := r.runManagedGit(context.Background(), repoDir, os.Environ(), "rev-parse", "HEAD"); err != nil {
		t.Fatalf("runManagedGit(MicroVM): %v", err)
	}
	procsRaw, err := os.ReadFile(filepath.Join(cgDir, "cgroup.procs"))
	if err != nil || strings.TrimSpace(string(procsRaw)) == "" {
		t.Fatalf("agent cgroup.procs not written for managed git: raw=%q err=%v", string(procsRaw), err)
	}
}
