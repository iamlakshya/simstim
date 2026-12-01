//go:build linux

package guest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

var currentEUID = os.Geteuid

func setAgentExecCredential(cmd *exec.Cmd, groups []uint32) {
	if currentEUID() != 0 {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{
		Uid:    GuestAgentUID,
		Gid:    GuestAgentGID,
		Groups: groups,
	}
}

// chownPathForAgent recursively chowns created files under rootDir to
// GuestAgentUID:GuestAgentGID when running as root inside a microvm before the
// agent starts. When skipDir is non-empty (for example a workspace mounted
// inside a mirrored HOME directory), that subtree is skipped.
func chownPathForAgent(rootDir, skipDir string) {
	if os.Geteuid() != 0 || rootDir == "" {
		return
	}
	cleanSkip := ""
	if skipDir != "" {
		cleanSkip = filepath.Clean(skipDir)
	}
	_ = filepath.WalkDir(rootDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if cleanSkip != "" && filepath.Clean(p) == cleanSkip {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		//nolint:gosec // G122: chowning guest tmpfs home as PID 1 before agent starts
		_ = os.Lchown(p, GuestAgentUID, GuestAgentGID)
		return nil
	})
}

func chownMicroVMDir(dir string, uid, gid int, mode os.FileMode) error {
	//nolint:gosec // G301: caller explicitly supplies required guest directory mode (0700 or 0750)
	if err := os.MkdirAll(dir, mode); err != nil {
		return fmt.Errorf("create dir %s: %w", dir, err)
	}
	//nolint:gosec // G703: dir is constructed by wall-init under guest /run
	if err := os.Chmod(dir, mode); err != nil {
		return fmt.Errorf("chmod dir %s: %w", dir, err)
	}
	if os.Geteuid() == 0 {
		//nolint:gosec // G703: dir is constructed by wall-init under guest /run
		_ = os.Chown(dir, uid, gid)
	}
	return nil
}

func chownFileForAgent(path string) {
	if os.Geteuid() == 0 {
		_ = os.Chown(path, GuestAgentUID, GuestAgentGID)
	}
}

func killAgentGroup(pid int) {
	if pid > 1 && pid != syscall.Getpgrp() {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}
