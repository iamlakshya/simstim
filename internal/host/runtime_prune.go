package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

// keepRuntimeLabels is how many of the newest runtime labels the host cache
// always retains (isolation spec 14.9.4).
const keepRuntimeLabels = 2

// PruneRuntime removes unreferenced runtime artefacts, old runtime labels,
// stale incoming part files and unreferenced per-helper microvm tools images
// according to isolation spec 14.9.4:
//   - Keep every file named by one of the two newest runtime labels.
//   - Keep every file (or runtime label) named by a non-deleted session manifest.
//   - Keep every tools image matching an installed kept helper, the running
//     helper, the current helper link or any live session's holder binary.
//   - Keep every file that arrived within the last hour (pruneGrace).
func PruneRuntime(ctx context.Context) ([]string, error) {
	unlock, err := lockRuntimeStore(ctx, true)
	if err != nil {
		return nil, err
	}
	defer unlock()

	old, err := oldRuntimeFiles() //nolint:contextcheck // oldRuntimeFiles uses bounded local socket liveness checks
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(old) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(old))
	var errs []error
	for _, p := range old {
		if rerr := removeArtefactEntry(p); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			errs = append(errs, rerr)
			continue
		}
		names = append(names, filepath.Base(p))
	}
	return names, errors.Join(errs...)
}

func removeArtefactEntry(p string) error {
	if fi, err := os.Lstat(p); err == nil && fi.IsDir() {
		return removeSessionDir(p)
	}
	if err := os.Remove(p); err != nil {
		return fmt.Errorf("remove %s: %w", p, err)
	}
	return nil
}

func oldRuntimeFiles() ([]string, error) {
	labels, err := readStoredRuntimeLabels()
	if err != nil {
		return nil, err
	}
	keepDigests, keepLabels, err := sessionRuntimeRefs()
	if err != nil {
		return nil, err
	}
	for _, hexDigest := range agents.PinnedSHA256Hexes() {
		keepDigests[hexDigest] = true
	}

	var old []string
	for i, l := range labels {
		if i < keepRuntimeLabels || keepLabels[l.Runtime] || time.Since(l.modTime) < pruneGrace {
			keepLabels[l.Runtime] = true
			markLabelDigests(keepDigests, l.Items)
			continue
		}
		old = append(old, l.path)
	}
	artefacts, err := oldArtefactFiles(keepDigests)
	if err != nil {
		return nil, err
	}
	agentDirs, err := oldExtractedAgentDirs(keepDigests)
	if err != nil {
		return nil, err
	}
	parts, err := oldIncomingPartFiles()
	if err != nil {
		return nil, err
	}
	tools, err := oldToolsImageFiles()
	if err != nil {
		return nil, err
	}
	old = append(old, artefacts...)
	old = append(old, agentDirs...)
	old = append(old, parts...)
	old = append(old, tools...)
	sort.Strings(old)
	return old, nil
}

func oldExtractedAgentDirs(keepDigests map[string]bool) ([]string, error) {
	kinds, err := os.ReadDir(paths.ArtefactsAgentsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read extracted agents directory: %w", err)
	}
	var old []string
	for _, k := range kinds {
		if !k.IsDir() {
			continue
		}
		kindDir := filepath.Join(paths.ArtefactsAgentsDir(), k.Name())
		entries, err := os.ReadDir(kindDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("read extracted agent directory %s: %w", k.Name(), err)
		}
		for _, e := range entries {
			p := filepath.Join(kindDir, e.Name())
			fi, err := os.Lstat(p)
			if err != nil || time.Since(fi.ModTime()) < pruneGrace {
				continue
			}
			if hexDigest, ok := api.NormalizeSHA256Hex(e.Name()); ok && keepDigests[hexDigest] {
				continue
			}
			old = append(old, p)
		}
	}
	return old, nil
}

func markLabelDigests(keep map[string]bool, items []api.RuntimeAsset) {
	for _, it := range items {
		if hexDigest, ok := api.NormalizeSHA256Hex(it.SHA256); ok {
			keep[hexDigest] = true
		}
	}
}

func oldArtefactFiles(keepDigests map[string]bool) ([]string, error) {
	entries, err := os.ReadDir(paths.ArtefactsSHA256Dir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read artefacts directory: %w", err)
	}
	var old []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(paths.ArtefactsSHA256Dir(), e.Name())
		fi, err := os.Lstat(p)
		if err != nil || time.Since(fi.ModTime()) < pruneGrace {
			continue
		}
		if hexDigest, ok := api.NormalizeSHA256Hex(e.Name()); ok && keepDigests[hexDigest] {
			continue
		}
		old = append(old, p)
	}
	return old, nil
}

func oldIncomingPartFiles() ([]string, error) {
	entries, err := os.ReadDir(paths.ArtefactsIncomingDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read incoming artefacts directory: %w", err)
	}
	var old []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".part") {
			continue
		}
		p := filepath.Join(paths.ArtefactsIncomingDir(), e.Name())
		fi, err := os.Lstat(p)
		if err != nil || time.Since(fi.ModTime()) < pruneGrace {
			continue
		}
		old = append(old, p)
	}
	return old, nil
}

func sessionRuntimeRefs() (digests, labels map[string]bool, err error) {
	digests = map[string]bool{}
	labels = map[string]bool{}
	entries, err := os.ReadDir(paths.SessionsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return digests, labels, nil
		}
		return nil, nil, fmt.Errorf("read sessions directory: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		m, err := LoadManifest(e.Name())
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, nil, err
		}
		addManifestRuntimeRefs(m, digests, labels)
	}
	return digests, labels, nil
}

func addManifestRuntimeRefs(m *Manifest, digests, labels map[string]bool) {
	if hexDigest, ok := api.NormalizeSHA256Hex(m.Agents); ok {
		digests[hexDigest] = true
	}
	if m.Wall == nil {
		return
	}
	if m.Wall.Runtime != "" {
		labels[m.Wall.Runtime] = true
	}
	for _, d := range m.Wall.RuntimeFiles {
		if hexDigest, ok := api.NormalizeSHA256Hex(d); ok {
			digests[hexDigest] = true
		}
	}
	markLabelDigests(digests, m.Wall.RuntimeAssets)
	for _, mt := range m.Wall.ExtraRO {
		if hexDigest, ok := artefactDigestFromPath(mt.Source); ok {
			digests[hexDigest] = true
		}
	}
}

func oldToolsImageFiles() ([]string, error) {
	dir := paths.ToolsImagesDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read tools images directory: %w", err)
	}
	keep, err := keptHelperDigests()
	if err != nil {
		return nil, err
	}
	type toolsGroup struct {
		files  []string
		newest time.Time
	}
	groups := map[string]*toolsGroup{}
	var old []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if hexDigest, ok := parseToolsImageFile(e.Name()); ok {
			g := groups[hexDigest]
			if g == nil {
				g = &toolsGroup{}
				groups[hexDigest] = g
			}
			g.files = append(g.files, p)
			if fi.ModTime().After(g.newest) {
				g.newest = fi.ModTime()
			}
			continue
		}
		if time.Since(fi.ModTime()) >= pruneGrace {
			old = append(old, p)
		}
	}
	for digest, g := range groups {
		if keep[digest] || time.Since(g.newest) < pruneGrace {
			continue
		}
		old = append(old, g.files...)
	}
	return old, nil
}

func parseToolsImageFile(name string) (string, bool) {
	rest, ok := strings.CutPrefix(name, "tools-")
	if !ok {
		return "", false
	}
	for _, suffix := range []string{".erofs.json", ".erofs.lock", ".erofs"} {
		if raw, trimmed := strings.CutSuffix(rest, suffix); trimmed {
			helperRaw, tag, hasTag := strings.Cut(raw, "-")
			hexDigest, valid := api.NormalizeSHA256Hex(helperRaw)
			if !valid || hexDigest != helperRaw {
				return "", false
			}
			if hasTag && !isLowerHexLen(tag, 16) {
				return "", false
			}
			return hexDigest, true
		}
	}
	return "", false
}

func isLowerHexLen(s string, want int) bool {
	if len(s) != want {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func keptHelperDigests() (map[string]bool, error) {
	keep := map[string]bool{}
	seenPaths := map[string]bool{}
	exe, err := selfExe()
	if err != nil {
		return nil, fmt.Errorf("locate running helper: %w", err)
	}
	if err := addHelperDigest(exe, seenPaths, keep); err != nil {
		return nil, err
	}
	bin := paths.BinDir()
	if err := addHelperDigest(filepath.Join(bin, "current", brand.HostBinary), seenPaths, keep); err != nil {
		return nil, err
	}

	prunable := map[string]bool{}
	for _, p := range oldHelpers() {
		prunable[filepath.Base(p)] = true
	}
	for _, d := range helperDirs() {
		if !prunable[d.Name()] {
			if err := addHelperDigest(filepath.Join(bin, d.Name(), brand.HostBinary), seenPaths, keep); err != nil {
				return nil, err
			}
		}
	}
	if err := addLiveSessionHelperDigests(seenPaths, keep); err != nil {
		return nil, err
	}
	return keep, nil
}

func addHelperDigest(p string, seenPaths, keep map[string]bool) error {
	if p == "" {
		return nil
	}
	clean := filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		clean = resolved
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("resolve helper %s: %w", p, err)
	}
	if seenPaths[clean] {
		return nil
	}
	seenPaths[clean] = true
	h, err := microvm.FileSHA256(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("hash helper %s: %w", clean, err)
	}
	keep[h] = true
	return nil
}

func addLiveSessionHelperDigests(seenPaths, keep map[string]bool) error {
	entries, err := os.ReadDir(paths.SessionsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read sessions directory for tools images: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		m, err := LoadManifest(e.Name())
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		if alive(e.Name()) && m.HolderBinary != "" {
			if err := addHelperDigest(m.HolderBinary, seenPaths, keep); err != nil {
				return err
			}
		}
	}
	return nil
}

func oldRuntimeFix() []fixItem {
	old, err := oldRuntimeFiles()
	if err != nil || len(old) == 0 {
		return nil
	}
	var size int64
	quoted := make([]string, len(old))
	for i, p := range old {
		if fi, err := os.Lstat(p); err == nil {
			if fi.IsDir() {
				size += dirSize(p)
			} else {
				size += fi.Size()
			}
		}
		quoted[i] = shellQuote(p)
	}
	return []fixItem{{Fix: api.Fix{
		ID:      "old-runtime",
		Problem: fmt.Sprintf("%s that nothing uses take %.1f MB", plural(len(old), "old runtime file", "old runtime files"), float64(size)/1e6),
		Action:  fmt.Sprintf("remove them, and keep the newest %d runtime labels, any runtime or tools image in use, and files from the last hour", keepRuntimeLabels),
		Command: "rm -rf -- " + strings.Join(quoted, " "),
	}, run: func() error {
		_, err := PruneRuntime(context.Background())
		return err
	}}}
}
