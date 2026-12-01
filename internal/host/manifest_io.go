package host

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
)

// maxManifestBytes caps session manifest reads to protect list/load loops from
// runaway or corrupt files.
const maxManifestBytes = 8 << 20

// SkipManifestSync disables fsync on manifest saves. Only tests (hosttest) set it.
var SkipManifestSync bool

// LoadManifest reads one session's manifest.
func LoadManifest(id string) (*Manifest, error) {
	return LoadManifestPath(paths.Manifest(id))
}

// LoadManifestPath reads a session manifest from path.
func LoadManifestPath(path string) (*Manifest, error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, fmt.Errorf("read the manifest %s: %w", path, err)
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(clean))
	if err != nil {
		return nil, fmt.Errorf("read the manifest %s: %w", path, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read the manifest %s: %w", path, err)
	}
	if len(b) > maxManifestBytes {
		return nil, fmt.Errorf("read the manifest %s: exceeds %d-byte limit", path, maxManifestBytes)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("read the manifest %s: %w", path, err)
	}
	return &m, nil
}

// Save writes the manifest atomically.
func (m *Manifest) Save() error {
	return m.SaveTo(paths.Manifest(m.ID))
}

// SaveTo writes the manifest atomically to path.
func (m *Manifest) SaveTo(path string) error {
	m.UpdatedAt = time.Now().UTC()
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("save the manifest of session %s: %w", m.ID, err)
	}
	dir := filepath.Dir(path)
	if err := paths.EnsurePrivateDir(dir); err != nil {
		return err
	}
	if err := writeFileAtomicSync(path, append(b, '\n'), 0o600, !SkipManifestSync, !SkipManifestSync); err != nil {
		return fmt.Errorf("save the manifest of session %s: %w", m.ID, err)
	}
	return nil
}

// writeFileAtomicSync writes data to a sibling temp file, sets mode, checks
// optional fsync and Close, atomically renames over dst, cleans up the temp
// file on every error path, and optionally fsyncs the parent directory.
func writeFileAtomicSync(dst string, data []byte, mode os.FileMode, syncFile, syncDir bool) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(dst)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", dst, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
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
	if syncFile {
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("sync %s: %w", dst, err)
		}
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", dst, err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("replace %s: %w", dst, err)
	}
	cleanup = false
	if syncDir {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	return nil
}
