package host

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
)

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
	b, err := root.ReadFile(filepath.Base(clean))
	if err != nil {
		return nil, fmt.Errorf("read the manifest %s: %w", path, err)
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
	tmp, err := os.CreateTemp(dir, ".manifest-*")
	if err != nil {
		return fmt.Errorf("save the manifest of session %s: %w", m.ID, err)
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return fmt.Errorf("save the manifest of session %s: %w", m.ID, err)
	}
	if !SkipManifestSync {
		if err := tmp.Sync(); err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
			return fmt.Errorf("save the manifest of session %s: %w", m.ID, err)
		}
	}
	tmp.Close()
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("save the manifest of session %s: %w", m.ID, err)
	}
	if !SkipManifestSync {
		// Make the rename itself durable, so a shutdown right after cannot lose it.
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			d.Close()
		}
	}
	return nil
}
