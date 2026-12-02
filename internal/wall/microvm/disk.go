// Package microvm holds shared guest-image, session-disk, dm-verity, vsock,
// KVM probing, verified launch and VMM process supervision helpers used by
// microvm wall drivers (Cloud Hypervisor, Firecracker and Nitro) and supply tools.
package microvm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

const (
	// DefaultSessionDiskBytes is the default session disk cap (10 GiB).
	DefaultSessionDiskBytes int64 = 10 << 30
	// MinSessionDiskBytes is the smallest ext4 session disk we format (16 MiB).
	MinSessionDiskBytes int64 = 16 << 20
	// defaultMkfsExt4Timeout bounds mkfs.ext4 formatting when ctx has no deadline.
	defaultMkfsExt4Timeout = 2 * time.Minute
)

// beforeFormatSessionDiskHook is called inside EnsureSessionDiskFromDir right
// before formatting under the per-disk lock; nil in production, set in tests.
var beforeFormatSessionDiskHook func(path string)

// FindMkfsExt4 locates mkfs.ext4 on PATH or standard sbin directories (on
// Debian/Ubuntu, /sbin is often omitted from a non-root user's PATH).
func FindMkfsExt4(lookPath func(string) (string, error), stat func(string) (os.FileInfo, error)) (string, error) {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if stat == nil {
		stat = os.Stat
	}
	if p, err := lookPath("mkfs.ext4"); err == nil && p != "" {
		return p, nil
	}
	for _, candidate := range []string{"/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4"} {
		if fi, err := stat(candidate); err == nil && !fi.IsDir() {
			return candidate, nil
		}
	}
	return "", errors.New("mkfs.ext4 is not installed on this host. Try: install e2fsprogs (for example, sudo apt-get install -y e2fsprogs)")
}

// EnsureSessionDisk ensures an ext4 session disk exists at path (spec 20.3).
//
// If path already exists as a non-empty regular file, EnsureSessionDisk leaves
// it untouched and NEVER formats it again. Otherwise it creates a sparse file
// of sizeBytes (mode 0600) under a temporary name in the same directory,
// formats it with `mkfs.ext4 -q -F -E root_owner=1000:1000`, and renames it
// atomically into place under a per-destination lock.
func EnsureSessionDisk(ctx context.Context, path string, sizeBytes int64, mkfsBin string) (created bool, err error) {
	return EnsureSessionDiskFromDir(ctx, path, sizeBytes, "", mkfsBin)
}

// EnsureSessionDiskFromDir creates and formats an ext4 session disk at path
// when absent, optionally pre-populating its filesystem root from sourceDir via
// `mkfs.ext4 -d` without requiring root privileges (decision 0061).
// A per-destination advisory lock serialises the existence check, formatting
// and atomic install so concurrent callers never overwrite an existing disk.
func EnsureSessionDiskFromDir(ctx context.Context, path string, sizeBytes int64, sourceDir, mkfsBin string) (created bool, err error) {
	cleanPath := filepath.Clean(path)
	if ok, checkErr := checkExistingSessionDisk(cleanPath); checkErr != nil {
		return false, checkErr
	} else if ok {
		return false, nil
	}

	if sizeBytes <= 0 {
		sizeBytes = DefaultSessionDiskBytes
	}
	if sizeBytes < MinSessionDiskBytes {
		return false, fmt.Errorf("session disk size %d bytes is below the 16 MiB minimum. Try: set disk_max to 16M or higher", sizeBytes)
	}
	if mkfsBin == "" {
		mkfsBin, err = FindMkfsExt4(nil, nil)
		if err != nil {
			return false, err
		}
	}

	dir := filepath.Dir(cleanPath)
	if err := paths.EnsurePrivateDir(dir); err != nil {
		return false, fmt.Errorf("prepare session disk folder: %w", err)
	}

	unlock, err := wall.LockFile(ctx, cleanPath+".lock", true)
	if err != nil {
		return false, fmt.Errorf("lock session disk %s: %w", cleanPath, err)
	}
	defer unlock()

	// Re-check under the exclusive lock so a concurrent creator's disk is kept.
	if ok, checkErr := checkExistingSessionDisk(cleanPath); checkErr != nil {
		return false, checkErr
	} else if ok {
		return false, nil
	}
	if beforeFormatSessionDiskHook != nil {
		beforeFormatSessionDiskHook(cleanPath)
	}

	tmp, err := os.CreateTemp(dir, ".disk-*.img")
	if err != nil {
		return false, fmt.Errorf("create temp session disk: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("chmod temp session disk: %w", err)
	}
	if err := tmp.Truncate(sizeBytes); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("size temp session disk to %d bytes: %w. Try: check free disk space", sizeBytes, err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("close temp session disk: %w", err)
	}

	// Format with root_owner=1000:1000 so /work and state folders belong to uid/gid 1000 (spec 20.3).
	mkfsArgs := []string{"-q", "-F", "-E", "root_owner=1000:1000"}
	if sourceDir != "" {
		mkfsArgs = append(mkfsArgs, "-d", sourceDir)
	}
	mkfsArgs = append(mkfsArgs, tmpPath)
	mkfsCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		mkfsCtx, cancel = context.WithTimeout(ctx, defaultMkfsExt4Timeout)
		defer cancel()
	}
	out, err := procrun.RunCmd(mkfsCtx, mkfsBin, mkfsArgs...)
	if err != nil {
		return false, fmt.Errorf("format session disk with mkfs.ext4 (%s): %w. Try: check e2fsprogs and disk space", strings.TrimSpace(string(out)), err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return false, fmt.Errorf("set session disk permissions: %w", err)
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		return false, fmt.Errorf("install session disk: %w", err)
	}
	cleanup = false
	return true, nil
}

func checkExistingSessionDisk(path string) (exists bool, err error) {
	fi, statErr := os.Stat(path)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return false, nil
		}
		return false, fmt.Errorf("stat session disk %s: %w", path, statErr)
	}
	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("session disk %s is not a regular file. Try: remove the invalid path and recreate the session", path)
	}
	if fi.Size() > 0 {
		return true, nil
	}
	return false, fmt.Errorf("session disk %s is empty (0 bytes). Try: remove the corrupt disk or recreate the session", path)
}

// VerifySessionDiskCap checks that the session disk at path has apparent size
// and host allocated blocks (matching `du`) at or below capBytes (spec 17.1).
func VerifySessionDiskCap(path string, capBytes int64) (allocated, apparent int64, err error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, 0, fmt.Errorf("stat session disk %s: %w", path, err)
	}
	apparent = fi.Size()
	allocated, err = SessionDiskAllocatedBytes(path)
	if err != nil {
		return 0, apparent, err
	}
	if capBytes > 0 && apparent > capBytes {
		return allocated, apparent, fmt.Errorf("session disk apparent size %d exceeds disk_max %d", apparent, capBytes)
	}
	if capBytes > 0 && allocated > capBytes {
		return allocated, apparent, fmt.Errorf("session disk allocated size %d exceeds disk_max %d", allocated, capBytes)
	}
	return allocated, apparent, nil
}
