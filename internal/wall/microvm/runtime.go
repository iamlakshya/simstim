package microvm

import (
	"encoding/json"
	"fmt"
	"io"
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

// maxRuntimeMetadataBytes caps stored runtime label and tools sidecar JSON
// reads so corrupted or oversized metadata files cannot exhaust memory.
const maxRuntimeMetadataBytes int64 = 1 << 20

func readBoundedRegularFromRoot(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open metadata %s: %w", name, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat metadata %s: %w", name, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	if limit > 0 && fi.Size() > limit {
		return nil, fmt.Errorf("%s exceeds %d byte metadata cap", name, limit)
	}
	var r io.Reader = f
	if limit > 0 {
		r = io.LimitReader(f, limit+1)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read metadata %s: %w", name, err)
	}
	if limit > 0 && int64(len(b)) > limit {
		return nil, fmt.Errorf("%s exceeds %d byte metadata cap", name, limit)
	}
	return b, nil
}

// ReadBoundedMetadataFile reads a regular metadata file confined via
// os.OpenRoot with the 1 MiB microvm metadata size cap.
func ReadBoundedMetadataFile(path string) ([]byte, error) {
	return readBoundedRegularFile(path, maxRuntimeMetadataBytes)
}

func readBoundedRegularFile(path string, limit int64) ([]byte, error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, fmt.Errorf("open metadata dir for %s: %w", clean, err)
	}
	defer func() { _ = root.Close() }()
	return readBoundedRegularFromRoot(root, filepath.Base(clean), limit)
}

// ReadToolsSidecar reads <toolsPath>.json confined to filepath.Dir(toolsPath)
// via os.OpenRoot with a bounded regular-file read and returns its DiskVerity
// descriptor.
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
	b, err := readBoundedRegularFromRoot(root, base+".json", maxRuntimeMetadataBytes)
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

// ResolveStoredLabel scans stored runtime label JSON files confined to
// paths.ArtefactsRuntimeDir() (trying preferredLabel first when valid, then
// remaining labels ordered newest RecordedAt / modTime / name first) and
// returns the first label accepted by parse.
func ResolveStoredLabel[T any](preferredLabel string, parse func(api.StoredRuntimeLabel, string) (T, bool)) (T, bool) {
	var zero T
	arch := runtime.GOARCH
	runtimeDir := paths.ArtefactsRuntimeDir()
	root, err := os.OpenRoot(runtimeDir)
	if err != nil {
		return zero, false
	}
	defer func() { _ = root.Close() }()

	preferredName := ""
	if preferredLabel != "" {
		if !api.ValidRuntimeLabel(preferredLabel) {
			return zero, false
		}
		preferredName = preferredLabel + ".json"
		if rec, ok := readStoredLabelFromRoot(root, preferredName); ok {
			if bundle, ok := parse(rec, arch); ok {
				return bundle, true
			}
		}
	}
	entries, err := os.ReadDir(runtimeDir)
	if err != nil {
		return zero, false
	}
	type labelCandidate struct {
		rec     api.StoredRuntimeLabel
		modTime time.Time
	}
	var cands []labelCandidate
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			continue
		}
		if preferredName != "" && name == preferredName {
			continue
		}
		rec, ok := readStoredLabelFromRoot(root, name)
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

func readStoredLabelFromRoot(root *os.Root, name string) (api.StoredRuntimeLabel, bool) {
	b, err := readBoundedRegularFromRoot(root, name, maxRuntimeMetadataBytes)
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

// ReadStoredLabelJSON reads and decodes one StoredRuntimeLabel JSON manifest
// with a bounded regular-file read.
func ReadStoredLabelJSON(path string) (api.StoredRuntimeLabel, bool) {
	b, err := readBoundedRegularFile(path, maxRuntimeMetadataBytes)
	if err != nil {
		return api.StoredRuntimeLabel{}, false
	}
	var rec api.StoredRuntimeLabel
	if json.Unmarshal(b, &rec) != nil {
		return api.StoredRuntimeLabel{}, false
	}
	return rec, true
}
