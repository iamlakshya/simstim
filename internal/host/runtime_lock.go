package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/filelock"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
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
	unlock, err := filelock.LockContext(ctx, lockPath, wait, exclusive)
	if err != nil {
		if errors.Is(err, filelock.ErrBusy) {
			return nil, UserError("busy", busyMsg, "Wait for it to finish, then try again.")
		}
		return nil, err
	}
	return unlock, nil
}

// writeFileAtomicSynced writes data to a dot-prefixed temporary file beside
// dst via os.Root, fsyncs it before closing, and renames it into place atomically.
//
//nolint:unparam // explicit file mode keeps callers self-documenting
func writeFileAtomicSynced(dst string, data []byte, mode os.FileMode) error {
	return wall.WriteFileAtomic(dst, data, mode)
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
