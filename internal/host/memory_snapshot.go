package host

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
)

const (
	// MemorySnapshotSchemaVersion is the current memory.json schema version.
	MemorySnapshotSchemaVersion = 1
	// MemoryRestoredLabel is written on Manifest.Labels when a supervisor
	// wakes a session from a saved memory snapshot rather than cold-booting.
	MemoryRestoredLabel = "memory_restored"
	// MemoryFallbackLabel records the cleaned reason on Manifest.Labels when a
	// saved memory snapshot could not be restored and the session started cold.
	MemoryFallbackLabel = "memory_fallback"
)

// MemorySnapshotMeta is the trusted sidecar written beside a paused microvm's
// memory snapshot directory (paths.MemorySnapshotMeta, decision 0067, DX 17).
type MemorySnapshotMeta struct {
	Version       int       `json:"version"`
	Driver        string    `json:"driver"`
	VMMVersion    string    `json:"vmm_version,omitempty"`
	Runtime       string    `json:"runtime,omitempty"`
	ToolsRootHash string    `json:"tools_root_hash,omitempty"`
	ImageRootHash string    `json:"image_root_hash,omitempty"`
	AgentsDigest  string    `json:"agents_digest,omitempty"`
	CPUs          int       `json:"cpus"`
	MemoryBytes   int64     `json:"memory_bytes"`
	VsockSocket   string    `json:"vsock_socket,omitempty"`
	PausedAt      time.Time `json:"paused_at"`
	BytesOnDisk   int64     `json:"bytes_on_disk,omitempty"`
}

// MemorySnapshotExpect holds the current host/session runtime values that a
// saved memory snapshot must match before VMM restore is attempted.
type MemorySnapshotExpect struct {
	Driver        string
	Runtime       string
	ToolsRootHash string
	ImageRootHash string
	AgentsDigest  string
	CPUs          int
	MemoryBytes   int64
	VsockSocket   string
}

// HasMemorySnapshot reports whether session id has both a memory snapshot
// directory and its metadata sidecar on disk.
func HasMemorySnapshot(id string) bool {
	if !validID(id) {
		return false
	}
	fi, err := os.Stat(paths.MemorySnapshotDir(id))
	if err != nil || !fi.IsDir() {
		return false
	}
	mf, err := os.Stat(paths.MemorySnapshotMeta(id))
	return err == nil && mf.Mode().IsRegular()
}

// WasMemoryRestored reports whether m's last start restored from a memory
// snapshot rather than cold-booting.
func WasMemoryRestored(m *Manifest) bool {
	return m != nil && m.Labels[MemoryRestoredLabel] != ""
}

// MemoryFallbackReason returns the reason m's last wake fell back from a saved
// memory snapshot to a cold boot, or empty when no fallback occurred.
func MemoryFallbackReason(m *Manifest) string {
	if m == nil {
		return ""
	}
	return m.Labels[MemoryFallbackLabel]
}

func resolveStartAgainLimits(m *Manifest) Limits {
	keepMemLimits := isMicroVM(m) && m.Wall != nil && m.Wall.MemoryKept && HasMemorySnapshot(m.ID)
	prev := m.Limits
	limits := resolveSessionLimits(m.Limits.MemoryAsked, m.Limits.CPUsAsked, m.Limits.DiskMax, m.Agent.Kind, isWalled(m))
	limits.MaxRunSeconds = prev.MaxRunSeconds
	if keepMemLimits {
		if prev.MemoryMax > 0 {
			limits.MemoryMax = prev.MemoryMax
		}
		if prev.CPUs > 0 {
			limits.CPUs = prev.CPUs
		}
	}
	return limits
}

// LoadMemorySnapshotMeta reads and decodes paths.MemorySnapshotMeta(id).
func LoadMemorySnapshotMeta(id string) (MemorySnapshotMeta, error) {
	if !validID(id) {
		return MemorySnapshotMeta{}, fmt.Errorf("invalid session id %q", id)
	}
	p := paths.MemorySnapshotMeta(id)
	root, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return MemorySnapshotMeta{}, fmt.Errorf("open memory snapshot dir: %w", err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(filepath.Base(p))
	if err != nil {
		return MemorySnapshotMeta{}, fmt.Errorf("read memory snapshot metadata: %w", err)
	}
	var meta MemorySnapshotMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return MemorySnapshotMeta{}, fmt.Errorf("decode memory snapshot metadata: %w", err)
	}
	return meta, nil
}

// InstallMemorySnapshot atomically moves tmpDir into paths.MemorySnapshotDir(id)
// and writes the accompanying memory.json metadata sidecar with mode 0600.
func InstallMemorySnapshot(id, tmpDir string, meta MemorySnapshotMeta) error {
	if !validID(id) {
		return fmt.Errorf("invalid session id %q", id)
	}
	if meta.Version == 0 {
		meta.Version = MemorySnapshotSchemaVersion
	}
	if meta.PausedAt.IsZero() {
		meta.PausedAt = time.Now().UTC()
	}
	bytesOnDisk, err := snapshotDirSize(tmpDir)
	if err != nil {
		return err
	}
	meta.BytesOnDisk = bytesOnDisk

	finalDir := paths.MemorySnapshotDir(id)
	oldDir := filepath.Join(paths.SessionDir(id), ".memory-old-"+NewID()[:6])
	hadOld := false
	if _, serr := os.Stat(finalDir); serr == nil {
		if err := os.Rename(finalDir, oldDir); err != nil {
			return fmt.Errorf("rotate previous memory snapshot: %w", err)
		}
		hadOld = true
	}
	if err := os.Rename(tmpDir, finalDir); err != nil {
		if hadOld {
			_ = os.Rename(oldDir, finalDir)
		}
		return fmt.Errorf("install memory snapshot dir: %w", err)
	}
	if err := writeMemorySnapshotMeta(id, meta); err != nil {
		_ = os.RemoveAll(finalDir)
		if hadOld {
			_ = os.Rename(oldDir, finalDir)
		}
		return err
	}
	if hadOld {
		_ = os.RemoveAll(oldDir)
	}
	return nil
}

// ValidateMemorySnapshot checks whether session id's memory snapshot matches
// expect and has intact VMM snapshot files. When invalid, reason explains why
// so the caller can log it and fall back cleanly to a cold start.
func ValidateMemorySnapshot(id string, expect MemorySnapshotExpect) (meta MemorySnapshotMeta, reason string, ok bool) {
	meta, err := LoadMemorySnapshotMeta(id)
	if err != nil {
		return MemorySnapshotMeta{}, "missing or unreadable memory snapshot metadata", false
	}
	if meta.Version != MemorySnapshotSchemaVersion {
		return meta, fmt.Sprintf("unsupported memory snapshot version %d", meta.Version), false
	}
	if expect.Driver != "" && meta.Driver != expect.Driver {
		return meta, fmt.Sprintf("wall driver changed (%s -> %s)", meta.Driver, expect.Driver), false
	}
	if expect.Runtime != "" && meta.Runtime != "" && meta.Runtime != expect.Runtime {
		return meta, "microvm runtime changed", false
	}
	if expect.ToolsRootHash != "" && meta.ToolsRootHash != "" && !strings.EqualFold(meta.ToolsRootHash, expect.ToolsRootHash) {
		return meta, "host helper tools image changed", false
	}
	if expect.ImageRootHash != "" && meta.ImageRootHash != "" && !strings.EqualFold(meta.ImageRootHash, expect.ImageRootHash) {
		return meta, "root image changed", false
	}
	if expect.AgentsDigest != "" && meta.AgentsDigest != "" && !strings.EqualFold(meta.AgentsDigest, expect.AgentsDigest) {
		return meta, "agents disk changed", false
	}
	if expect.CPUs > 0 && meta.CPUs > 0 && meta.CPUs != expect.CPUs {
		return meta, fmt.Sprintf("CPU count changed (%d -> %d)", meta.CPUs, expect.CPUs), false
	}
	if expect.MemoryBytes > 0 && meta.MemoryBytes > 0 && meta.MemoryBytes != expect.MemoryBytes {
		return meta, "memory size changed", false
	}
	if expect.VsockSocket != "" && meta.VsockSocket != "" && meta.VsockSocket != expect.VsockSocket {
		return meta, "runtime socket path changed", false
	}
	if why := verifySnapshotFiles(paths.MemorySnapshotDir(id), meta.Driver); why != "" {
		return meta, why, false
	}
	return meta, "", true
}

// RemoveMemorySnapshot deletes session id's memory snapshot directory, metadata
// sidecar and any leftover temporary staging folders.
func RemoveMemorySnapshot(id string) error {
	if !validID(id) {
		return nil
	}
	var firstErr error
	for _, p := range []string{paths.MemorySnapshotMeta(id), paths.MemorySnapshotDir(id)} {
		if err := os.RemoveAll(p); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	sessDir := paths.SessionDir(id)
	if entries, err := os.ReadDir(sessDir); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".memory-tmp-") || strings.HasPrefix(e.Name(), ".memory-old-") {
				_ = os.RemoveAll(filepath.Join(sessDir, e.Name()))
			}
		}
	}
	return firstErr
}

func verifySnapshotFiles(dir, driver string) string {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return "memory snapshot directory is missing"
	}
	var required []string
	switch driver {
	case chv.DriverName:
		required = []string{"config.json", "state.json", "memory-ranges"}
	case firecracker.DriverName:
		required = []string{firecracker.SnapshotStateFile, firecracker.SnapshotMemoryFile}
	default:
		entries, rerr := os.ReadDir(dir)
		if rerr != nil || len(entries) == 0 {
			return "memory snapshot directory is empty"
		}
		return ""
	}
	for _, name := range required {
		st, serr := os.Stat(filepath.Join(dir, name))
		if serr != nil || !st.Mode().IsRegular() || st.Size() <= 0 {
			return "memory snapshot file " + name + " is missing or empty"
		}
	}
	return ""
}

func snapshotDirSize(dir string) (int64, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, fmt.Errorf("read memory snapshot dir %s: %w", dir, err)
	}
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			return 0, fmt.Errorf("stat snapshot file %s: %w", e.Name(), err)
		}
		total += fi.Size()
	}
	return total, nil
}

func writeMemorySnapshotMeta(id string, meta MemorySnapshotMeta) error {
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("encode memory snapshot metadata: %w", err)
	}
	p := paths.MemorySnapshotMeta(id)
	dir := filepath.Dir(p)
	if err := paths.EnsurePrivateDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".memory-meta-*")
	if err != nil {
		return fmt.Errorf("create temp memory metadata: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write memory metadata: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync memory metadata: %w", err)
	}
	_ = tmp.Close()
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod memory metadata: %w", err)
	}
	if err := os.Rename(tmpPath, p); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("install memory metadata: %w", err)
	}
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
