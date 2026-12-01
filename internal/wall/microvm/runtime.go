package microvm

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall"
)

// SessionIDFromOpenArg resolves a session ID from either a bare session ID or
// a session directory path passed to wall.Driver.Open(ctx, sessionDir).
func SessionIDFromOpenArg(driver, sessionDirOrID string) (string, error) {
	trimmed := strings.TrimSpace(sessionDirOrID)
	if trimmed == "" {
		return "", fmt.Errorf("%s open: missing session ID or directory. Try: pass a valid session directory", driver)
	}
	clean := filepath.Clean(trimmed)
	if clean == "." || clean == ".." || clean == string(filepath.Separator) {
		return "", fmt.Errorf("%s open: invalid session directory %q. Try: pass a valid session directory", driver, sessionDirOrID)
	}
	id := filepath.Base(clean)
	if id == "" || id == "." || id == ".." {
		return "", fmt.Errorf("%s open: invalid session directory %q. Try: pass a valid session directory", driver, sessionDirOrID)
	}
	return id, nil
}

// ReadToolsSidecar reads <toolsPath>.json confined to filepath.Dir(toolsPath)
// via os.OpenRoot and returns its DiskVerity descriptor.
func ReadToolsSidecar(toolsPath string) (DiskVerity, bool) {
	clean := filepath.Clean(toolsPath)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return DiskVerity{}, false
	}
	defer func() { _ = root.Close() }()
	base := filepath.Base(clean)
	if fi, err := root.Stat(base); err != nil || fi.IsDir() {
		return DiskVerity{}, false
	}
	b, err := root.ReadFile(base + ".json")
	if err != nil {
		return DiskVerity{}, false
	}
	var rec ToolsRecord
	if err := json.Unmarshal(b, &rec); err != nil || rec.RootHash == "" || rec.DataBlocks == 0 {
		return DiskVerity{}, false
	}
	return DiskVerity{
		Path:          clean,
		RootHash:      rec.RootHash,
		DataBlocks:    rec.DataBlocks,
		HasSuperblock: false,
		FSType:        rec.FSType,
	}, true
}

// ResolveToolsAsset decodes dm-verity metadata for a stored tools asset,
// preferring inline RootHash/DataBlocks metadata on the asset and falling back
// to an os.OpenRoot-confined sidecar JSON beside toolsPath.
func ResolveToolsAsset(toolsPath string, toolsAsset *api.RuntimeAsset) (DiskVerity, bool) {
	if toolsAsset != nil && toolsAsset.RootHash != "" && toolsAsset.DataBlocks > 0 {
		return DiskVerity{
			Path:          toolsPath,
			RootHash:      toolsAsset.RootHash,
			Salt:          toolsAsset.Salt,
			DataBlocks:    toolsAsset.DataBlocks,
			HasSuperblock: false,
		}, true
	}
	if toolsPath != "" {
		return ReadToolsSidecar(toolsPath)
	}
	return DiskVerity{}, false
}

// BuildVerifiedSpec builds a supply.VerifiedSpec from a stored runtime label
// entry. Entries with Size <= 0 are rejected so missing size metadata cannot
// silently disable execution-time launch verification.
func BuildVerifiedSpec(name, hexDigest, fsVerity string, size int64) (*supply.VerifiedSpec, bool) {
	if size <= 0 {
		return nil, false
	}
	return &supply.VerifiedSpec{
		Name:     name,
		SHA256:   hexDigest,
		FSVerity: fsVerity,
		Size:     size,
	}, true
}

// ResolveStoredLabel scans stored runtime label JSON files under
// paths.ArtefactsRuntimeDir() (trying preferredLabel first, then remaining
// labels ordered newest RecordedAt / modTime / name first) and returns the
// first label accepted by parse.
func ResolveStoredLabel[T any](preferredLabel string, parse func(api.StoredRuntimeLabel, string) (T, bool)) (T, bool) {
	var zero T
	arch := runtime.GOARCH
	if preferredLabel != "" {
		if !api.ValidRuntimeLabel(preferredLabel) {
			return zero, false
		}
		if rec, ok := ReadStoredLabelJSON(paths.RuntimeLabelFile(preferredLabel)); ok {
			if bundle, ok := parse(rec, arch); ok {
				return bundle, true
			}
		}
	}
	entries, err := os.ReadDir(paths.ArtefactsRuntimeDir())
	if err != nil {
		return zero, false
	}
	type labelCandidate struct {
		rec     api.StoredRuntimeLabel
		modTime time.Time
	}
	var cands []labelCandidate
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		p := filepath.Join(paths.ArtefactsRuntimeDir(), e.Name())
		if preferredLabel != "" && p == paths.RuntimeLabelFile(preferredLabel) {
			continue
		}
		rec, ok := ReadStoredLabelJSON(p)
		if !ok || len(rec.Items) == 0 {
			continue
		}
		var mod time.Time
		if fi, serr := e.Info(); serr == nil {
			mod = fi.ModTime()
		}
		cands = append(cands, labelCandidate{rec: rec, modTime: mod})
	}
	sort.Slice(cands, func(i, j int) bool {
		if !cands[i].rec.RecordedAt.Equal(cands[j].rec.RecordedAt) {
			return cands[i].rec.RecordedAt.After(cands[j].rec.RecordedAt)
		}
		if !cands[i].modTime.Equal(cands[j].modTime) {
			return cands[i].modTime.After(cands[j].modTime)
		}
		return cands[i].rec.Runtime > cands[j].rec.Runtime
	})
	for _, c := range cands {
		if bundle, ok := parse(c.rec, arch); ok {
			return bundle, true
		}
	}
	return zero, false
}

// ReadStoredLabelJSON reads and decodes one StoredRuntimeLabel JSON manifest.
func ReadStoredLabelJSON(path string) (api.StoredRuntimeLabel, bool) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return api.StoredRuntimeLabel{}, false
	}
	var rec api.StoredRuntimeLabel
	if json.Unmarshal(b, &rec) != nil {
		return api.StoredRuntimeLabel{}, false
	}
	return rec, true
}

// PrepareSpecDefaults resolves default CPU count, memory limit, session disk
// ceiling and optional rootfs DiskVerity from a wall.Spec.
func PrepareSpecDefaults(spec wall.Spec) (cpus int, mem, diskMax int64, img *DiskVerity) {
	cpus = spec.CPUs
	if cpus <= 0 {
		cpus = 2
	}
	mem = spec.MemoryMax
	if mem <= 0 {
		mem = 1 << 30
	}
	diskMax = spec.DiskMax
	if diskMax <= 0 {
		diskMax = DefaultSessionDiskBytes
	}
	if spec.Image != nil && spec.Image.Path != "" {
		img = &DiskVerity{
			Path:          spec.Image.Path,
			RootHash:      spec.Image.RootHash,
			DataBlocks:    spec.Image.DataBlocks,
			HasSuperblock: true,
		}
	}
	return cpus, mem, diskMax, img
}

// ErrOpenedKillUnsupported is returned by opened microvm handles that cannot
// forcibly terminate a VMM process without an owned process handle.
var ErrOpenedKillUnsupported = errors.New("cannot force-kill an opened microvm without an owned process handle")
