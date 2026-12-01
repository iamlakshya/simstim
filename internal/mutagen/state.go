package mutagen

import (
	"context"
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

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/filelock"
)

const stateLockTimeout = 15 * time.Second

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

func withStateLock(ctx context.Context, dataDir string, fn func() error) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("create Mutagen state dir %s: %w", dataDir, err)
	}
	unlock, err := filelock.LockContext(ctx, filepath.Join(dataDir, ".state.lock"), stateLockTimeout, true)
	if err != nil {
		return fmt.Errorf("lock Mutagen state in %s: %w", dataDir, err)
	}
	defer unlock()
	return fn()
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
		removeSessionHomeUnlocked(homesPath, target)
		return nil
	})
}

// LookupSessionHome returns the recorded remote HOME for target, or "".
func LookupSessionHome(homesPath, target string) string {
	return loadHomes(homesPath)[target]
}

func saveSessionHomeUnlocked(homesPath, target, remoteHome string) error {
	if target == "" || remoteHome == "" {
		return nil
	}
	m := loadHomes(homesPath)
	m[target] = remoteHome
	return writeJSONAtomic(homesPath, m)
}

func removeSessionHomeUnlocked(homesPath, target string) {
	if target == "" {
		return
	}
	m := loadHomes(homesPath)
	if _, ok := m[target]; !ok {
		return
	}
	delete(m, target)
	_ = writeJSONAtomic(homesPath, m)
}

func loadHomes(path string) map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return m
	}
	_ = json.Unmarshal(b, &m)
	return m
}

func loadActiveSyncs(path string) []ActiveSync {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil
	}
	var list []ActiveSync
	_ = json.Unmarshal(b, &list)
	return list
}

func recordActiveSyncUnlocked(path string, rec ActiveSync) error {
	list := loadActiveSyncs(path)
	out := make([]ActiveSync, 0, len(list)+1)
	for _, item := range list {
		if item.Name != rec.Name {
			out = append(out, item)
		}
	}
	out = append(out, rec)
	return writeJSONAtomic(path, out)
}

func removeActiveSyncUnlocked(path, name string) int {
	list := loadActiveSyncs(path)
	out := make([]ActiveSync, 0, len(list))
	for _, item := range list {
		if item.Name != name {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		_ = os.Remove(path)
		return 0
	}
	_ = writeJSONAtomic(path, out)
	return len(out)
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
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod %s: %w", dst, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", dst, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", dst, err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("install %s: %w", dst, err)
	}
	keep = true
	return nil
}
