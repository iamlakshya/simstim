//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

const maxMkfsOutputBytes = 64 << 10

type diskInstallOps interface {
	copyOps
	dirSyncOps
}

// stageAndInstallSessionDisk formats a fresh sparse ext4 session disk inside
// the root-only 0700 staging directory using a verified system mkfs.ext4
// binary, then installs it into sessRoot via os.Root (O_CREATE|O_EXCL temp +
// fchown + fchmod 0660 + Rename) without touching vms/<id>/'s 02770 mode.
func stageAndInstallSessionDisk(sessRoot *os.Root, stagingDir string, sizeBytes int64, uid, gid int, ops diskInstallOps) error {
	if fi, err := sessRoot.Lstat("session.disk"); err == nil {
		if !fi.Mode().IsRegular() {
			return errors.New("session.disk is not a regular file")
		}
		if fi.Size() <= 0 {
			return errors.New("session.disk is empty")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat session.disk: %w", err)
	}

	if sizeBytes <= 0 {
		sizeBytes = microvm.DefaultSessionDiskBytes
	}
	if sizeBytes < microvm.MinSessionDiskBytes {
		return fmt.Errorf("session disk size %d bytes is below the %d minimum", sizeBytes, microvm.MinSessionDiskBytes)
	}

	mkfsBin, err := findTrustedSystemBinary("mkfs.ext4", []string{"/usr/sbin/mkfs.ext4", "/sbin/mkfs.ext4", "/usr/bin/mkfs.ext4"})
	if err != nil {
		return err
	}

	if err := verifyStagingDir(stagingDir); err != nil {
		return err
	}
	stagingRoot, err := os.OpenRoot(stagingDir)
	if err != nil {
		return fmt.Errorf("open disk staging dir: %w", err)
	}
	defer stagingRoot.Close()

	stageName := "disk-" + randomHex8() + ".img"
	sf, err := stagingRoot.OpenFile(stageName, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("create staged session disk: %w", err)
	}
	defer func() { _ = stagingRoot.Remove(stageName) }()
	if err := sf.Truncate(sizeBytes); err != nil {
		_ = sf.Close()
		return fmt.Errorf("size staged session disk: %w", err)
	}
	if err := sf.Close(); err != nil {
		return fmt.Errorf("close staged session disk: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stagePath := filepath.Join(stagingDir, stageName)
	rootOwner := fmt.Sprintf("root_owner=%d:%d", api.GuestAgentUID, api.GuestAgentGID)
	if out, merr := runBoundedMkfs(ctx, mkfsBin, "-q", "-F", "-E", rootOwner, stagePath); merr != nil {
		return fmt.Errorf("format staged session disk (%s): %w", strings.TrimSpace(out), merr)
	}

	srcFile, err := stagingRoot.OpenFile(stageName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("reopen staged session disk: %w", err)
	}
	defer srcFile.Close()
	sfi, err := srcFile.Stat()
	if err != nil || !sfi.Mode().IsRegular() {
		return errors.New("staged session disk is not a regular file")
	}

	tmpName := ".session.disk." + randomHex8() + ".tmp"
	if err := copyFileIntoRootTemp(ctx, sessRoot, srcFile, sfi.Size(), sizeBytes, tmpName, uid, gid, ops); err != nil {
		return fmt.Errorf("install session disk: %w", err)
	}
	if err := sessRoot.Rename(tmpName, "session.disk"); err != nil {
		_ = sessRoot.Remove(tmpName)
		return fmt.Errorf("commit session disk: %w", err)
	}
	if err := ops.DirFSync(sessRoot); err != nil {
		return fmt.Errorf("fsync session vm dir: %w", err)
	}
	return nil
}

func verifyStagingDir(stagingDir string) error {
	fi, err := os.Lstat(stagingDir)
	if err != nil {
		return fmt.Errorf("stat disk staging dir: %w", err)
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("disk staging path is not a directory")
	}
	if os.Geteuid() == 0 {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st == nil || st.Uid != 0 {
			return errors.New("disk staging dir must be owned by root")
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return errors.New("disk staging dir must not be group- or world-writable")
		}
	}
	return nil
}

func runBoundedMkfs(ctx context.Context, mkfsBin string, args ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("run %s: %w", mkfsBin, err)
	}
	// Use WithoutCancel so os/exec does not race cmd.Wait() with an unguarded
	// Cancel callback; cancellation and reaping are coordinated through
	// ProcessGuard so a root process never signals a recycled PGID.
	cmd := exec.CommandContext(context.WithoutCancel(ctx), mkfsBin, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/sbin:/usr/bin:/bin"}
	out := procrun.NewBoundedBuffer(maxMkfsOutputBytes)
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = procrun.DefaultReapWaitDelay
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start %s: %w", mkfsBin, err)
	}
	var guard procrun.ProcessGuard
	guard.SetPID(cmd.Process.Pid)
	done := make(chan struct{})
	stopCancel := context.AfterFunc(ctx, func() {
		_, _ = guard.WithLivePID(done, func(pid int) error {
			return syscall.Kill(-pid, syscall.SIGKILL)
		})
	})
	err := guard.Reap(cmd)
	close(done)
	stopCancel()
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return out.String(), fmt.Errorf("run %s (%w): %w", mkfsBin, cerr, err)
		}
		return out.String(), fmt.Errorf("run %s: %w", mkfsBin, err)
	}
	return out.String(), nil
}
