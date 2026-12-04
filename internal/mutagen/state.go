package mutagen

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/atomicfile"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/filelock"
)

const (
	stateLockTimeout   = 15 * time.Second
	sessionLockTimeout = 2 * time.Minute
)

// WarnOnce writes SyncWarningText to w once per stateDir using an atomic
// marker file, returning true when the warning was emitted.
func WarnOnce(stateDir string, w io.Writer) bool {
	if w == nil || stateDir == "" {
		return false
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		fmt.Fprintln(w, SyncWarningText)
		return true
	}
	marker := filepath.Join(stateDir, "sync-warned")
	f, err := os.OpenFile(filepath.Clean(marker), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return false
		}
		fmt.Fprintln(w, SyncWarningText)
		return true
	}
	_, _ = f.WriteString("warned\n")
	_ = f.Close()
	fmt.Fprintln(w, SyncWarningText)
	return true
}

// SessionName builds a deterministic, collision-resistant, Mutagen-safe
// session name for (host, id) within Mutagen's 63-byte limit.
func SessionName(hostName, sessionID string) string {
	sum := sha256.Sum256([]byte(hostName + "\x00" + sessionID))
	suffix := hex.EncodeToString(sum[:4])
	maxPrefix := 63 - 1 - len(suffix)
	prefix := sanitizeSyncName(brand.Name+"-"+hostName+"-"+sessionID, maxPrefix)
	return prefix + "-" + suffix
}

func sanitizeSyncName(raw string, maxLen int) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	if len(s) > maxLen {
		s = strings.TrimRight(s[:maxLen], "-")
	}
	if s == "" {
		return brand.Name + "-sync"
	}
	return s
}

// HomesPath returns the JSON map file storing target -> remote HOME for
// mutagen-scp wrappers inside dataDir.
func HomesPath(dataDir string) string { return filepath.Join(dataDir, "homes.json") }

// SessionsPath returns the JSON registry of active sync sessions inside dataDir.
func SessionsPath(dataDir string) string { return filepath.Join(dataDir, "sessions.json") }

// withSessionLock serialises Start, StopForSession and Handle.Stop for the same
// Mutagen session name across goroutines and processes. Lock ordering: always
// acquire withSessionLock before withStateLock, never the reverse.
func withSessionLock(ctx context.Context, dataDir, name string, fn func() error) error {
	if err := ensurePrivateDir(dataDir); err != nil {
		return fmt.Errorf("create Mutagen state dir %s: %w", dataDir, err)
	}
	unlock, err := filelock.LockContext(ctx, filepath.Join(dataDir, ".session-"+name+".lock"), sessionLockTimeout, true)
	if err != nil {
		return fmt.Errorf("lock Mutagen session %s in %s: %w", name, dataDir, err)
	}
	defer unlock()
	return fn()
}

func withStateLock(ctx context.Context, dataDir string, fn func() error) error {
	if err := ensurePrivateDir(dataDir); err != nil {
		return fmt.Errorf("create Mutagen state dir %s: %w", dataDir, err)
	}
	unlock, err := filelock.LockContext(ctx, filepath.Join(dataDir, ".state.lock"), stateLockTimeout, true)
	if err != nil {
		return fmt.Errorf("lock Mutagen state in %s: %w", dataDir, err)
	}
	defer unlock()
	return fn()
}

func randomGeneration() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate Mutagen sync generation: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// SaveSessionHome records target -> remoteHome in homesPath atomically under
// the state directory lock.
func SaveSessionHome(homesPath, target, remoteHome string) error {
	if target == "" || remoteHome == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), stateLockTimeout)
	defer cancel()
	return withStateLock(ctx, filepath.Dir(homesPath), func() error {
		return saveSessionHomeUnlocked(homesPath, target, remoteHome)
	})
}

// RemoveSessionHome removes target from homesPath under the state directory lock.
func RemoveSessionHome(homesPath, target string) {
	if target == "" {
		return
	}
	if _, err := os.Stat(homesPath); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), stateLockTimeout)
	defer cancel()
	_ = withStateLock(ctx, filepath.Dir(homesPath), func() error {
		return removeSessionHomeUnlocked(homesPath, target)
	})
}

// LookupSessionHome returns the recorded remote HOME for target, or "".
func LookupSessionHome(homesPath, target string) string {
	m, err := loadHomes(homesPath)
	if err != nil {
		return ""
	}
	return m[target]
}

// ListActive returns the currently tracked sync sessions for stateDir.
func ListActive(stateDir string) []ActiveSync {
	if stateDir == "" {
		return nil
	}
	list, err := loadActiveSyncs(SessionsPath(DataDir(stateDir)))
	if err != nil {
		return nil
	}
	return list
}

func saveSessionHomeUnlocked(homesPath, target, remoteHome string) error {
	if target == "" || remoteHome == "" {
		return nil
	}
	m, err := loadHomes(homesPath)
	if err != nil {
		return err
	}
	m[target] = remoteHome
	return writeJSONAtomic(homesPath, m)
}

func removeSessionHomeUnlocked(homesPath, target string) error {
	if target == "" {
		return nil
	}
	m, err := loadHomes(homesPath)
	if err != nil {
		return err
	}
	if _, ok := m[target]; !ok {
		return nil
	}
	delete(m, target)
	return writeJSONAtomic(homesPath, m)
}

func loadHomes(path string) (map[string]string, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("read Mutagen homes registry %s: %w", path, err)
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("decode Mutagen homes registry %s: %w", path, err)
	}
	if m == nil {
		return nil, fmt.Errorf("decode Mutagen homes registry %s: expected JSON object", path)
	}
	return m, nil
}

func loadActiveSyncs(path string) ([]ActiveSync, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read Mutagen sessions registry %s: %w", path, err)
	}
	var list []ActiveSync
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("decode Mutagen sessions registry %s: %w", path, err)
	}
	return list, nil
}

func ownsSyncGeneration(ctx context.Context, dataDir, name, generation string) (bool, error) {
	if generation == "" {
		return true, nil
	}
	var owned bool
	err := withStateLock(ctx, dataDir, func() error {
		list, err := loadActiveSyncs(SessionsPath(dataDir))
		if err != nil {
			return err
		}
		for _, item := range list {
			if item.Name == name && item.Generation == generation {
				owned = true
				break
			}
		}
		return nil
	})
	return owned, err
}

func recordActiveSyncUnlocked(path string, rec ActiveSync) error {
	list, err := loadActiveSyncs(path)
	if err != nil {
		return err
	}
	out := make([]ActiveSync, 0, len(list)+1)
	for _, item := range list {
		if item.Name != rec.Name {
			out = append(out, item)
		}
	}
	out = append(out, rec)
	return writeJSONAtomic(path, out)
}

func removeSyncStateUnlocked(dataDir, name, target, generation string) (remaining int, removed bool, err error) {
	sessPath := SessionsPath(dataDir)
	list, err := loadActiveSyncs(sessPath)
	if err != nil {
		return 0, false, err
	}
	out := make([]ActiveSync, 0, len(list))
	targetInUse := false
	for _, item := range list {
		if item.Name == name && (generation == "" || item.Generation == generation) {
			removed = true
			continue
		}
		if target != "" && item.Target == target {
			targetInUse = true
		}
		out = append(out, item)
	}
	if !removed {
		return len(list), false, nil
	}
	// Validate homes.json before mutating sessions.json so a corrupt homes
	// registry fails closed without stripping the active session entry.
	var homes map[string]string
	updateHomes := false
	homesPath := HomesPath(dataDir)
	if target != "" && !targetInUse {
		homes, err = loadHomes(homesPath)
		if err != nil {
			return len(list), false, err
		}
		if _, ok := homes[target]; ok {
			delete(homes, target)
			updateHomes = true
		}
	}
	if len(out) == 0 {
		if err := os.Remove(sessPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return len(list), false, fmt.Errorf("remove %s: %w", sessPath, err)
		}
	} else if err := writeJSONAtomic(sessPath, out); err != nil {
		return len(list), false, err
	}
	if updateHomes {
		if err := writeJSONAtomic(homesPath, homes); err != nil {
			return len(out), true, err
		}
	}
	return len(out), true, nil
}

func validateStartState(ctx context.Context, dataDir, homesPath string) error {
	return withStateLock(ctx, dataDir, func() error {
		if _, err := loadHomes(homesPath); err != nil {
			return err
		}
		_, err := loadActiveSyncs(SessionsPath(dataDir))
		return err
	})
}

func stopDaemonIfNoOtherActive(ctx context.Context, dataDir, bin string, env []string, excludeName string) {
	if bin == "" {
		return
	}
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), syncCleanupTimeout)
	defer cancel()
	_ = withStateLock(cleanCtx, dataDir, func() error {
		list, err := loadActiveSyncs(SessionsPath(dataDir))
		if err != nil {
			// Fail closed: if active sessions cannot be read, never stop the shared daemon.
			return err
		}
		for _, item := range list {
			if item.Name != excludeName {
				return nil
			}
		}
		_ = runMutagen(cleanCtx, syncTerminateWait, bin, env, "daemon", "stop")
		return nil
	})
}

func unregisterStartStateLocked(ctx context.Context, dataDir, bin string, env []string, name, target, generation string) {
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), syncCleanupTimeout)
	defer cancel()
	_ = withStateLock(cleanCtx, dataDir, func() error {
		remaining, removed, err := removeSyncStateUnlocked(dataDir, name, target, generation)
		if err != nil {
			return err
		}
		if removed && remaining == 0 && bin != "" {
			_ = runMutagen(cleanCtx, syncTerminateWait, bin, env, "daemon", "stop")
		}
		return nil
	})
}

func registerStartState(ctx context.Context, dataDir, homesPath, target, remoteHome string, rec ActiveSync) error {
	return withStateLock(ctx, dataDir, func() error {
		homes, err := loadHomes(homesPath)
		if err != nil {
			return err
		}
		prevHome, hadPrev := homes[target]
		if err := saveSessionHomeUnlocked(homesPath, target, remoteHome); err != nil {
			return err
		}
		if err := recordActiveSyncUnlocked(SessionsPath(dataDir), rec); err != nil {
			if hadPrev {
				_ = saveSessionHomeUnlocked(homesPath, target, prevHome)
			} else {
				_ = removeSessionHomeUnlocked(homesPath, target)
			}
			return err
		}
		return nil
	})
}

func writeExecAtomic(dst string, data []byte) error {
	return writeFileModeAtomic(dst, data, 0o700)
}

func writeJSONAtomic(dst string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode json: %w", err)
	}
	return writeFileModeAtomic(dst, append(b, '\n'), 0o600)
}

func writeFileModeAtomic(dst string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if err := atomicfile.WriteFile(dst, data, mode); err != nil {
		return fmt.Errorf("write %s: %w", dst, err)
	}
	return nil
}
