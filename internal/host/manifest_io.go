package host

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
)

// MaxManifestBytes caps session manifest reads and bounded manifest growth to
// protect list/load loops from runaway or corrupt files.
const (
	MaxManifestBytes = 8 << 20
	maxManifestBytes = MaxManifestBytes
	maxHostMetaBytes = 64 << 10
)

// SkipManifestSync disables fsync on manifest saves. Only tests (hosttest) set it.
var SkipManifestSync bool

func readBoundedRootFileStrict(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("read %s: exceeds %d-byte limit", name, limit)
	}
	return b, nil
}

func readBoundedFileStrict(path string, limit int64) ([]byte, error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer root.Close()
	b, err := readBoundedRootFileStrict(root, filepath.Base(clean), limit)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}

// LoadManifest reads one session's manifest.
func LoadManifest(id string) (*Manifest, error) {
	return LoadManifestPath(paths.Manifest(id))
}

// LoadManifestPath reads a session manifest from path.
func LoadManifestPath(path string) (*Manifest, error) {
	b, err := readBoundedFileStrict(path, maxManifestBytes)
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
	if err := writeFileAtomicSync(path, append(b, '\n'), 0o600, !SkipManifestSync, !SkipManifestSync); err != nil {
		return fmt.Errorf("save the manifest of session %s: %w", m.ID, err)
	}
	recentFoldersGen.Add(1)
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

// writeFileAtomicSync writes data to a sibling temp file via os.Root, sets
// mode, checks optional fsync and Close, atomically renames over dst, cleans up
// the temp file on every error path, and optionally fsyncs the parent directory.
// When syncFile is true it delegates to wall.WriteFileAtomic (os.Root-confined).
func writeFileAtomicSync(dst string, data []byte, mode os.FileMode, syncFile, syncDir bool) error {
	clean := filepath.Clean(dst)
	if syncFile {
		if err := wall.WriteFileAtomic(clean, data, mode); err != nil {
			return err
		}
	} else {
		if err := writeFileAtomicNoSync(clean, data, mode); err != nil {
			return err
		}
	}
	if syncDir {
		if err := syncParentDir(filepath.Dir(clean)); err != nil {
			return err
		}
	}
	return nil
}

func writeFileAtomicNoSync(clean string, data []byte, mode os.FileMode) error {
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return fmt.Errorf("open %s: %w", filepath.Dir(clean), err)
	}
	defer root.Close()
	name := filepath.Base(clean)
	var randBuf [8]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return fmt.Errorf("generate temp name for %s: %w", clean, err)
	}
	tmp := "." + name + "." + hex.EncodeToString(randBuf[:]) + ".tmp"
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", clean, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = f.Close()
			_ = root.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		return fmt.Errorf("chmod %s: %w", clean, err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", clean, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", clean, err)
	}
	if err := root.Rename(tmp, name); err != nil {
		return fmt.Errorf("replace %s: %w", clean, err)
	}
	committed = true
	return nil
}

func syncParentDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open dir %s for sync: %w", dir, err)
	}
	serr := d.Sync()
	cerr := d.Close()
	if serr != nil && !errors.Is(serr, unix.EINVAL) && !errors.Is(serr, unix.ENOSYS) {
		return fmt.Errorf("sync dir %s: %w", dir, serr)
	}
	if cerr != nil {
		return fmt.Errorf("close dir %s: %w", dir, cerr)
	}
	return nil
}
