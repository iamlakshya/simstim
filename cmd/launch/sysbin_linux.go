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

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/wall/chv"
)

var trustedSystemPrefixes = []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"}

func hasTrustedSystemPrefix(p string) bool {
	clean := filepath.Clean(p)
	for _, pref := range trustedSystemPrefixes {
		if strings.HasPrefix(clean, pref) {
			return true
		}
	}
	return false
}

// findTrustedSystemBinary resolves a host binary strictly from fixed system
// locations (never PATH), verifying that the entry, its resolved target and
// its parent directory are root-owned and not group- or world-writable.
func findTrustedSystemBinary(name string, candidates []string) (string, error) {
	for _, cand := range candidates {
		resolved, ok := verifyTrustedBinary(cand)
		if ok {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("trusted root-owned %s binary not found in standard system locations", name)
}

func verifyTrustedBinary(cand string) (string, bool) {
	if !hasTrustedSystemPrefix(cand) {
		return "", false
	}
	lfi, err := os.Lstat(cand)
	if err != nil {
		return "", false
	}
	lst, ok := lfi.Sys().(*syscall.Stat_t)
	if !ok || lst == nil || lst.Uid != 0 {
		return "", false
	}
	resolved := cand
	if lfi.Mode()&os.ModeSymlink != 0 {
		target, rerr := filepath.EvalSymlinks(cand)
		if rerr != nil || !hasTrustedSystemPrefix(target) {
			return "", false
		}
		resolved = target
	}
	rfi, err := os.Lstat(resolved)
	if err != nil || !rfi.Mode().IsRegular() {
		return "", false
	}
	perm := rfi.Mode().Perm()
	if perm&0o111 == 0 || perm&0o022 != 0 {
		return "", false
	}
	rst, ok := rfi.Sys().(*syscall.Stat_t)
	if !ok || rst == nil || rst.Uid != 0 {
		return "", false
	}
	dfi, err := os.Stat(filepath.Dir(resolved))
	if err != nil || !dfi.IsDir() || dfi.Mode().Perm()&0o022 != 0 {
		return "", false
	}
	dst, ok := dfi.Sys().(*syscall.Stat_t)
	if !ok || dst == nil || dst.Uid != 0 {
		return "", false
	}
	return resolved, true
}

// stageAndInstallSessionDisk formats a fresh sparse ext4 session disk inside
// the root-only 0700 staging directory using a verified system mkfs.ext4
// binary, then installs it into sessRoot via os.Root (O_CREATE|O_EXCL temp +
// fchown + fchmod 0660 + Rename) without touching vms/<id>/'s 02770 mode.
func stageAndInstallSessionDisk(sessRoot *os.Root, stagingDir string, sizeBytes int64, uid, gid int, ops runtimeOps) error {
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
		sizeBytes = chv.DefaultSessionDiskBytes
	}
	if sizeBytes < chv.MinSessionDiskBytes {
		return fmt.Errorf("session disk size %d bytes is below the %d minimum", sizeBytes, chv.MinSessionDiskBytes)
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
	cmd := exec.CommandContext(ctx, mkfsBin, "-q", "-F", "-E", "root_owner=1000:1000", stagePath)
	cmd.Env = []string{"PATH=/usr/sbin:/sbin:/usr/bin:/bin"}
	if out, merr := cmd.CombinedOutput(); merr != nil {
		return fmt.Errorf("format staged session disk (%s): %w", strings.TrimSpace(string(out)), merr)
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
	if err := copyFileIntoRootTemp(sessRoot, srcFile, tmpName, uid, gid, ops); err != nil {
		return fmt.Errorf("install session disk: %w", err)
	}
	if err := sessRoot.Rename(tmpName, "session.disk"); err != nil {
		_ = sessRoot.Remove(tmpName)
		return fmt.Errorf("commit session disk: %w", err)
	}
	ops.DirFSync(sessRoot)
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

// openSessionLogInRoot opens vms/<id>/vmm.log strictly through os.Root with
// O_NOFOLLOW|O_NONBLOCK so symlinks and FIFOs can never redirect or block root
// while holding slot/session locks, then sets ownership and 0660 on the fd.
func openSessionLogInRoot(vmsDir, sessionID string, uid, gid int, ops runtimeOps) (*os.File, error) {
	vmsRoot, err := os.OpenRoot(vmsDir)
	if err != nil {
		return nil, fmt.Errorf("open vms dir: %w", err)
	}
	defer vmsRoot.Close()
	sessRoot, err := vmsRoot.OpenRoot(sessionID)
	if err != nil {
		return nil, fmt.Errorf("open session vm dir: %w", err)
	}
	defer sessRoot.Close()

	logFile, err := sessRoot.OpenFile("vmm.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o660)
	if err != nil {
		return nil, fmt.Errorf("open vmm log: %w", err)
	}
	fi, err := logFile.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = logFile.Close()
		return nil, errors.New("vmm.log is not a regular file")
	}
	_, _ = unix.FcntlInt(logFile.Fd(), unix.F_SETFL, unix.O_WRONLY|unix.O_APPEND)
	if err := ops.ChownFile(logFile, uid, gid); err != nil {
		_ = logFile.Close()
		return nil, fmt.Errorf("chown vmm log: %w", err)
	}
	if err := logFile.Chmod(0o660); err != nil {
		_ = logFile.Close()
		return nil, fmt.Errorf("chmod vmm log: %w", err)
	}
	return logFile, nil
}
