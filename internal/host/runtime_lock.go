package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

// runtimeLockWait bounds how long runtime store and label lock acquisitions
// wait before returning a busy error. Tests shorten it.
var runtimeLockWait = 30 * time.Second

// lockRuntimeStore coordinates runtime artefact installs (shared) with
// PruneRuntime (exclusive) via artefacts/.store.lock. Lock order is always
// .store.lock before any per-label .<label>.lock.
func lockRuntimeStore(ctx context.Context, exclusive bool) (func(), error) {
	if err := paths.EnsurePrivateDir(paths.ArtefactsDir()); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(paths.ArtefactsDir(), ".store.lock")
	return acquireFlockWithContext(ctx, lockPath, exclusive, runtimeLockWait,
		"another runtime install or prune is running on this host")
}

// lockRuntimeLabel serialises read-modify-write updates to one runtime label
// receipt under artefacts/runtime/.<label>.lock.
func lockRuntimeLabel(ctx context.Context, label string) (func(), error) {
	if err := paths.EnsurePrivateDir(paths.ArtefactsRuntimeDir()); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(paths.ArtefactsRuntimeDir(), "."+label+".lock")
	return acquireFlockWithContext(ctx, lockPath, true, runtimeLockWait,
		fmt.Sprintf("another update to runtime label %s is running on this host", label))
}

func acquireFlockWithContext(ctx context.Context, lockPath string, exclusive bool, wait time.Duration, busyMsg string) (func(), error) {
	how := unix.LOCK_SH | unix.LOCK_NB
	if exclusive {
		how = unix.LOCK_EX | unix.LOCK_NB
	}
	deadline := time.Now().Add(wait)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return nil, fmt.Errorf("lock %s: %w", lockPath, err)
		}
		err = unix.Flock(int(f.Fd()), how)
		if err == nil {
			return func() {
				_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		_ = f.Close()
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			return nil, fmt.Errorf("lock %s: %w", lockPath, err)
		}
		if wait <= 0 || !time.Now().Before(deadline) {
			return nil, UserError("busy", busyMsg, "Wait for it to finish, then try again.")
		}
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// writeFileAtomicSynced writes data to a dot-prefixed temporary file beside
// dst, fsyncs it before closing, and renames it into place atomically.
//
//nolint:unparam // explicit file mode keeps callers self-documenting
func writeFileAtomicSynced(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, "."+filepath.Base(dst)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", dst, err)
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod %s: %w", dst, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", dst, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync %s: %w", dst, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", dst, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		return fmt.Errorf("replace %s: %w", dst, err)
	}
	cleanup = false
	return nil
}

// artefactDigestFromPath returns the 64-hex SHA-256 digest referenced by a
// host mount source under artefacts/sha256/<hex> or
// artefacts/agents/<kind>/<hex>[/...].
func artefactDigestFromPath(raw string) (string, bool) {
	if strings.TrimSpace(raw) == "" {
		return "", false
	}
	clean := filepath.Clean(raw)
	if rel, err := filepath.Rel(paths.ArtefactsSHA256Dir(), clean); err == nil &&
		rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		seg := strings.SplitN(rel, string(filepath.Separator), 2)[0]
		if hexDigest, ok := api.NormalizeSHA256Hex(seg); ok {
			return hexDigest, true
		}
	}
	if rel, err := filepath.Rel(paths.ArtefactsAgentsDir(), clean); err == nil &&
		rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		parts := strings.Split(rel, string(filepath.Separator))
		if len(parts) >= 2 {
			if hexDigest, ok := api.NormalizeSHA256Hex(parts[1]); ok {
				return hexDigest, true
			}
		}
	}
	return "", false
}
