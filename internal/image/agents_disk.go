package image

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/supply"
)

// Spec 20.4 caps for the read-only agents disk.
const (
	MaxAgentsDiskBytes   int64 = 4 << 30 // 4 GiB
	MaxAgentsDiskEntries       = 500_000 // 500,000 entries
	agentsUID                  = api.GuestAgentUID
	agentsGID                  = api.GuestAgentGID
)

// AgentSource describes one agent to copy into the read-only agents disk.
// When Pinned is true, BinaryPath (and optional PackageDir) come from the
// host's verified content-addressed artefact store and are placed under
// pkg/<Kind>/ and bin/<BinaryName> without mirroring any host filesystem path.
type AgentSource struct {
	Kind        string
	BinaryName  string
	BinaryPath  string
	InstallDirs []string
	PackageDir  string
	Pinned      bool
}

// AgentsDiskOptions configures BuildAgentsDisk and EnsureAgentsDisk. Zero
// fields use defaults.
type AgentsDiskOptions struct {
	MkfsErofs         string // path to mkfs.erofs; defaults to LookPath("mkfs.erofs")
	AllowExt4Fallback bool   // when true and mkfs.erofs is absent, fall back to hcsshim tar2ext4 (.img)
	MaxBytes          int64
	MaxEntries        int
}

// AgentsDir returns the agents-disk directory inside the store.
func (s *Store) AgentsDir() string { return filepath.Join(s.Dir, "agents") }

const maxAgentsRebuildAttempts = 3

// EnsureAgentsDisk returns the newest read-only agents disk for sources,
// reusing latest.json without rebuilding when its source digest and format
// still match and the image file exists on disk. When any installed agent was
// added, updated, replaced (even with identical size and mtime) or removed, it
// builds and records a new disk (spec 20.4).
func (s *Store) EnsureAgentsDisk(ctx context.Context, sources []AgentSource, opts AgentsDiskOptions) (rec api.AgentsDiskRecord, rebuilt bool, err error) {
	maxBytes, maxEntries := agentsDiskCaps(opts)
	plan, _, err := collectAgentsPlan(ctx, sources, maxBytes, maxEntries)
	if err != nil {
		return api.AgentsDiskRecord{}, false, err
	}
	srcDigest := plan.sourceDigest()
	plan.close()

	_, desiredFormat, err := resolveAgentsBuilder(opts)
	if err != nil {
		return api.AgentsDiskRecord{}, false, err
	}
	if latest, ok := s.reusableAgentsDisk(srcDigest, desiredFormat); ok {
		return latest, false, nil
	}
	return s.buildAgentsDiskLocked(ctx, sources, opts, true)
}

func (s *Store) reusableAgentsDisk(srcDigest, desiredFormat string) (api.AgentsDiskRecord, bool) {
	latest, err := s.LatestAgentsDisk()
	if err != nil || latest.SourceDigest != srcDigest || latest.Path == "" {
		return api.AgentsDiskRecord{}, false
	}
	gotFormat := latest.Format
	if gotFormat == "" {
		gotFormat = AgentsFormatEROFS
	}
	if desiredFormat != "" && gotFormat != desiredFormat {
		return api.AgentsDiskRecord{}, false
	}
	fi, serr := os.Stat(latest.Path)
	if serr != nil || !fi.Mode().IsRegular() {
		return api.AgentsDiskRecord{}, false
	}
	return latest, true
}

// ResolveAgentsDisk validates digest ("sha256:<hex>" or "<hex>") and returns
// the read-only disk image path stored under <store>/agents/.
func (s *Store) ResolveAgentsDisk(digest string) (string, error) {
	hexDigest := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(digest), "sha256:"))
	if !isHex64(hexDigest) {
		return "", agentsDiskError(fmt.Sprintf("invalid agents disk digest %q", digest), "Rebuild the agents disk on the host.", nil)
	}
	root, err := os.OpenRoot(s.AgentsDir())
	if err != nil {
		return "", agentsDiskError("the host has no agents disk store yet", "Run `agents install` or rebuild the agents disk on the host.", err)
	}
	defer root.Close()
	for _, ext := range []string{".erofs", ".img"} {
		name := hexDigest + ext
		if fi, serr := root.Stat(name); serr == nil && fi.Mode().IsRegular() {
			return filepath.Join(s.AgentsDir(), name), nil
		}
	}
	return "", agentsDiskError(fmt.Sprintf("agents disk sha256:%s is missing from the store", hexDigest), "Rebuild the agents disk on the host.", os.ErrNotExist)
}

// BuildAgentsDisk streams the host's installed agents as one deterministic tar
// archive directly into `mkfs.erofs --tar=f --force-uid=1000 --force-gid=1000`
// (or pure-Go hcsshim tar2ext4 when opts.AllowExt4Fallback is enabled and
// mkfs.erofs is absent) and stores the resulting read-only image at
// `<store>/agents/<sha256>.{erofs,img}` (reuse.md part A, spec 20.4).
func (s *Store) BuildAgentsDisk(ctx context.Context, sources []AgentSource, opts AgentsDiskOptions) (api.AgentsDiskRecord, error) {
	rec, _, err := s.buildAgentsDiskLocked(ctx, sources, opts, false)
	return rec, err
}

func (s *Store) buildAgentsDiskLocked(ctx context.Context, sources []AgentSource, opts AgentsDiskOptions, reuseIfCurrent bool) (api.AgentsDiskRecord, bool, error) {
	mkfsBin, format, err := resolveAgentsBuilder(opts)
	if err != nil {
		return api.AgentsDiskRecord{}, false, err
	}
	maxBytes, maxEntries := agentsDiskCaps(opts)

	agentsDir := s.AgentsDir()
	if err := os.MkdirAll(agentsDir, 0o700); err != nil {
		return api.AgentsDiskRecord{}, false, fmt.Errorf("create agents disk folder: %w", err)
	}
	unlock, err := lockFileContext(ctx, filepath.Join(agentsDir, "build.lock"), true)
	if err != nil {
		return api.AgentsDiskRecord{}, false, err
	}
	defer unlock()

	var lastErr error
	for attempt := range maxAgentsRebuildAttempts {
		plan, agentKinds, perr := collectAgentsPlan(ctx, sources, maxBytes, maxEntries)
		if perr != nil {
			return api.AgentsDiskRecord{}, false, perr
		}
		srcDigest := plan.sourceDigest()
		if reuseIfCurrent {
			if latest, ok := s.reusableAgentsDisk(srcDigest, format); ok {
				plan.close()
				return latest, false, nil
			}
		}
		rec, berr := s.writeAgentsDiskLocked(ctx, agentsDir, mkfsBin, format, maxBytes, plan, agentKinds, srcDigest)
		plan.close()
		if berr == nil {
			return rec, true, nil
		}
		if !errors.Is(berr, errAgentsSourceChanged) {
			return api.AgentsDiskRecord{}, false, berr
		}
		lastErr = berr
		if attempt == maxAgentsRebuildAttempts-1 {
			break
		}
	}
	return api.AgentsDiskRecord{}, false, agentsDiskError(
		"agent files changed repeatedly while building the agents disk",
		"Wait for any running agent install to finish and try again.",
		lastErr,
	)
}

func (s *Store) writeAgentsDiskLocked(ctx context.Context, agentsDir, mkfsBin, format string, maxBytes int64, plan *agentsPlan, agentKinds []string, srcDigest string) (api.AgentsDiskRecord, error) {
	ext := agentsDiskExt(format)
	tmpFile, err := os.CreateTemp(agentsDir, ".agents-*"+ext)
	if err != nil {
		return api.AgentsDiskRecord{}, fmt.Errorf("create temporary agents disk: %w", err)
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if format == AgentsFormatExt4 {
		if err := runTar2Ext4(ctx, tmpPath, plan, maxBytes); err != nil {
			return api.AgentsDiskRecord{}, err
		}
	} else {
		if err := runMkfsErofs(ctx, mkfsBin, tmpPath, plan); err != nil {
			return api.AgentsDiskRecord{}, err
		}
	}

	hexDigest, size, err := supply.FileDigest(tmpPath)
	if err != nil {
		return api.AgentsDiskRecord{}, fmt.Errorf("hash agents disk: %w", err)
	}
	if size > maxBytes {
		return api.AgentsDiskRecord{}, agentsDiskError(
			fmt.Sprintf("agents disk is %d bytes, over the %d byte limit", size, maxBytes),
			"", nil,
		)
	}
	//nolint:gosec // G302: read-only disk image, mode 0444 per spec 20.4
	if err := os.Chmod(tmpPath, 0o444); err != nil {
		return api.AgentsDiskRecord{}, fmt.Errorf("set agents disk mode: %w", err)
	}

	finalPath := filepath.Join(agentsDir, hexDigest+ext)
	if _, err := os.Stat(finalPath); err == nil {
		_ = os.Remove(tmpPath)
		cleanup = false
	} else {
		if err := os.Rename(tmpPath, finalPath); err != nil {
			return api.AgentsDiskRecord{}, fmt.Errorf("install agents disk: %w", err)
		}
		cleanup = false
	}

	rec := api.AgentsDiskRecord{
		Digest:       "sha256:" + hexDigest,
		Path:         finalPath,
		Format:       format,
		SourceDigest: srcDigest,
		Size:         size,
		Agents:       agentKinds,
		BuiltAt:      s.now(),
	}
	if err := writeJSONAtomic(filepath.Join(agentsDir, hexDigest+".json"), rec); err != nil {
		return api.AgentsDiskRecord{}, fmt.Errorf("save agents disk record: %w", err)
	}
	if err := writeJSONAtomic(filepath.Join(agentsDir, "latest.json"), rec); err != nil {
		return api.AgentsDiskRecord{}, fmt.Errorf("save latest agents disk record: %w", err)
	}
	return rec, nil
}

// AgentsDiskRecord returns the persisted metadata record for the agents disk
// identified by digest ("sha256:<hex>" or "<hex>"). It reads the per-digest
// sidecar `<hex>.json`, falling back to `latest.json` only when the sidecar
// does not exist yet and `latest.json` matches digest.
func (s *Store) AgentsDiskRecord(digest string) (api.AgentsDiskRecord, error) {
	hexDigest := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(digest), "sha256:"))
	if !isHex64(hexDigest) {
		return api.AgentsDiskRecord{}, agentsDiskError(fmt.Sprintf("invalid agents disk digest %q", digest), "Rebuild the agents disk on the host.", nil)
	}
	root, err := os.OpenRoot(s.AgentsDir())
	if err != nil {
		return api.AgentsDiskRecord{}, fmt.Errorf("open agents disk store: %w", err)
	}
	defer root.Close()
	b, rerr := root.ReadFile(hexDigest + ".json")
	if rerr != nil {
		if errors.Is(rerr, os.ErrNotExist) {
			if latest, lerr := s.LatestAgentsDisk(); lerr == nil {
				latestHex := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(latest.Digest), "sha256:"))
				if latestHex == hexDigest {
					return latest, nil
				}
			}
		}
		return api.AgentsDiskRecord{}, fmt.Errorf("read agents disk record %s: %w", hexDigest, rerr)
	}
	var rec api.AgentsDiskRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return api.AgentsDiskRecord{}, fmt.Errorf("decode agents disk record %s: %w", hexDigest, err)
	}
	if rec.Digest != "" {
		gotHex := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rec.Digest), "sha256:"))
		if gotHex != hexDigest {
			return api.AgentsDiskRecord{}, fmt.Errorf("agents disk record %s has mismatched digest %q", hexDigest, rec.Digest)
		}
	}
	return rec, nil
}

// LatestAgentsDisk returns the newest built agents disk record, if present.
func (s *Store) LatestAgentsDisk() (api.AgentsDiskRecord, error) {
	b, err := os.ReadFile(filepath.Join(s.AgentsDir(), "latest.json"))
	if err != nil {
		return api.AgentsDiskRecord{}, fmt.Errorf("read latest agents disk: %w", err)
	}
	var rec api.AgentsDiskRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return api.AgentsDiskRecord{}, fmt.Errorf("decode latest agents disk: %w", err)
	}
	return rec, nil
}

// PruneAgentsDisks removes old agents disks that are neither the latest disk
// nor listed in keepHexes (spec 20.4).
func (s *Store) PruneAgentsDisks(keepHexes map[string]bool) ([]string, error) {
	agentsDir := s.AgentsDir()
	if _, err := os.Stat(agentsDir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("stat agents disks: %w", err)
	}
	unlock, err := lockFile(filepath.Join(agentsDir, "build.lock"), true)
	if err != nil {
		return nil, err
	}
	defer unlock()

	entries, err := os.ReadDir(agentsDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read agents disks: %w", err)
	}
	latestHex := ""
	rec, err := s.LatestAgentsDisk()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("prune agents disks: %w", err)
		}
	} else {
		latestHex = strings.TrimPrefix(rec.Digest, "sha256:")
	}
	var removed []string
	var removeErrs []error
	presentDisks := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		hexName, ok := cutAgentsDiskName(e.Name())
		if !ok {
			continue
		}
		if hexName == latestHex || keepHexes[hexName] {
			presentDisks[hexName] = true
			continue
		}
		if rerr := os.Remove(filepath.Join(agentsDir, e.Name())); rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				continue
			}
			removeErrs = append(removeErrs, fmt.Errorf("remove agents disk %s: %w", e.Name(), rerr))
			continue
		}
		if rerr := os.Remove(filepath.Join(agentsDir, hexName+".json")); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			removeErrs = append(removeErrs, fmt.Errorf("remove agents disk record %s.json: %w", hexName, rerr))
		}
		removed = append(removed, "sha256:"+hexName)
	}
	removeErrs = append(removeErrs, pruneOrphanAgentsDiskRecords(agentsDir, entries, latestHex, keepHexes, presentDisks)...)
	sort.Strings(removed)
	return removed, errors.Join(removeErrs...)
}

func pruneOrphanAgentsDiskRecords(agentsDir string, entries []os.DirEntry, latestHex string, keepHexes, presentDisks map[string]bool) []error {
	var errs []error
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		hexName, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !isHex64(hexName) || hexName == latestHex || keepHexes[hexName] || presentDisks[hexName] {
			continue
		}
		if rerr := os.Remove(filepath.Join(agentsDir, e.Name())); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove agents disk record %s: %w", e.Name(), rerr))
		}
	}
	return errs
}

func writeJSONAtomic(dst string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode json: %w", err)
	}
	b = append(b, '\n')
	return writeFileAtomic(dst, ".tmp-*.json", b, "json")
}

func writeFileAtomic(dst, pattern string, data []byte, label string) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), pattern)
	if err != nil {
		return fmt.Errorf("create temp %s: %w", label, err)
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod temp %s: %w", label, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp %s: %w", label, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync temp %s: %w", label, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp %s: %w", label, err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename %s: %w", label, err)
	}
	return nil
}
