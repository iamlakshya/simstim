package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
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

// scanSessionManifests walks paths.SessionsDir() and loads every session
// directory whose name is a valid session ID and differs from excludeID.
// Missing SessionsDir or concurrently vanished manifests are skipped; all
// other directory-read or manifest decode errors are returned via errors.Join.
func scanSessionManifests(excludeID string) ([]*Manifest, error) {
	entries, err := os.ReadDir(paths.SessionsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read sessions directory: %w", err)
	}
	manifests := make([]*Manifest, 0, len(entries))
	var scanErrs []error
	for _, e := range entries {
		if !e.IsDir() || !validID(e.Name()) || e.Name() == excludeID {
			continue
		}
		m, lerr := LoadManifest(e.Name())
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			scanErrs = append(scanErrs, fmt.Errorf("session %s: %w", e.Name(), lerr))
			continue
		}
		manifests = append(manifests, m)
	}
	return manifests, errors.Join(scanErrs...)
}

// writeFileAtomicSync writes data to a sibling temp file, sets mode, checks
// optional fsync and Close, atomically renames over dst, cleans up the temp
// file on every error path, and optionally fsyncs the parent directory.
// When syncFile is true it delegates to wall.WriteFileAtomic (os.Root-confined).
func writeFileAtomicSync(dst string, data []byte, mode os.FileMode, syncFile, syncDir bool) error {
	dir := filepath.Dir(dst)
	if syncFile {
		if err := wall.WriteFileAtomic(dst, data, mode); err != nil {
			return err
		}
	} else {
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
		if err := tmp.Close(); err != nil {
			return fmt.Errorf("close %s: %w", dst, err)
		}
		if err := os.Rename(tmpPath, dst); err != nil {
			return fmt.Errorf("replace %s: %w", dst, err)
		}
		cleanup = false
	}
	if syncDir {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	return nil
}
