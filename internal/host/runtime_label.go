package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

type storedLabelEntry struct {
	api.StoredRuntimeLabel
	path    string
	modTime time.Time
}

// readStoredRuntimeLabels returns every valid artefacts/runtime/<label>.json
// sorted newest first (by RecordedAt, then file ModTime, then label descending).
// If any label file cannot be read or decoded, it returns both the valid
// entries found and the first error so callers like PruneRuntime fail closed.
func readStoredRuntimeLabels() ([]storedLabelEntry, error) {
	dir := paths.ArtefactsRuntimeDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read runtime labels: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open runtime labels directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	var out []storedLabelEntry
	var firstErr error
	for _, e := range entries {
		entry, ok, err := readOneStoredRuntimeLabel(root, dir, e)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if ok {
			out = append(out, entry)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].RecordedAt.Equal(out[j].RecordedAt) {
			return out[i].RecordedAt.After(out[j].RecordedAt)
		}
		if !out[i].modTime.Equal(out[j].modTime) {
			return out[i].modTime.After(out[j].modTime)
		}
		return out[i].Runtime > out[j].Runtime
	})
	return out, firstErr
}

func readOneStoredRuntimeLabel(root *os.Root, dir string, e os.DirEntry) (storedLabelEntry, bool, error) {
	if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
		return storedLabelEntry{}, false, nil
	}
	label, ok := strings.CutSuffix(e.Name(), ".json")
	if !ok || !api.ValidRuntimeLabel(label) {
		return storedLabelEntry{}, false, nil
	}
	fi, err := root.Lstat(e.Name())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return storedLabelEntry{}, false, nil
		}
		return storedLabelEntry{}, false, fmt.Errorf("stat runtime label %s: %w", e.Name(), err)
	}
	if !fi.Mode().IsRegular() {
		return storedLabelEntry{}, false, nil
	}
	raw, err := root.ReadFile(e.Name())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return storedLabelEntry{}, false, nil
		}
		return storedLabelEntry{}, false, fmt.Errorf("read runtime label %s: %w", e.Name(), err)
	}
	var rec api.StoredRuntimeLabel
	if err := json.Unmarshal(raw, &rec); err != nil {
		return storedLabelEntry{}, false, fmt.Errorf("parse runtime label %s: %w", e.Name(), err)
	}
	if rec.Runtime == "" {
		rec.Runtime = label
	}
	if rec.RecordedAt.IsZero() {
		rec.RecordedAt = fi.ModTime().UTC()
	}
	return storedLabelEntry{
		StoredRuntimeLabel: rec,
		path:               filepath.Join(dir, e.Name()),
		modTime:            fi.ModTime(),
	}, true, nil
}

func recordRuntimeLabelCtx(ctx context.Context, label, release string, installed, labelItems []api.RuntimeAsset) error {
	unlock, err := lockRuntimeLabel(ctx, label)
	if err != nil {
		return err
	}
	defer unlock()

	items := installed
	if len(labelItems) > 0 {
		items = make([]api.RuntimeAsset, 0, len(labelItems))
		for _, raw := range labelItems {
			it, err := validateRuntimeAsset(raw, false)
			if err != nil {
				return err
			}
			fi, err := os.Lstat(paths.ArtefactFile(it.SHA256))
			if err != nil || !fi.Mode().IsRegular() || fi.Size() != it.Size {
				return UserError("runtime_missing", fmt.Sprintf("runtime file %s (%s) is not present in the host cache", it.Name, it.SHA256[:12]), "Retry installing the runtime.")
			}
			items = append(items, it)
		}
	}
	items, err = mergeExistingRuntimeLabelItems(label, items)
	if err != nil {
		return err
	}
	return writeStoredRuntimeLabel(label, release, items)
}

// mergeExistingRuntimeLabelItems preserves any valid, still-present artefacts
// from an existing receipt for label so a single-wall update cannot drop the
// other wall's digests from the shared runtime label receipt. Read or decode
// failures other than absence are returned so damaged receipts are never
// silently overwritten.
func mergeExistingRuntimeLabelItems(label string, incoming []api.RuntimeAsset) ([]api.RuntimeAsset, error) {
	seen := make(map[string]bool, len(incoming))
	out := make([]api.RuntimeAsset, 0, len(incoming))
	for _, it := range incoming {
		sha := strings.ToLower(strings.TrimSpace(it.SHA256))
		if sha == "" || seen[sha] {
			continue
		}
		seen[sha] = true
		out = append(out, it)
	}
	raw, err := os.ReadFile(paths.RuntimeLabelFile(label))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return nil, fmt.Errorf("read existing runtime receipt %s: %w", label, err)
	}
	var prev api.StoredRuntimeLabel
	if err := json.Unmarshal(raw, &prev); err != nil {
		return nil, fmt.Errorf("decode existing runtime receipt %s: %w", label, err)
	}
	for _, rawIt := range prev.Items {
		it, err := validateRuntimeAsset(rawIt, false)
		if err != nil || seen[it.SHA256] {
			continue
		}
		fi, err := os.Lstat(paths.ArtefactFile(it.SHA256))
		if err != nil || !fi.Mode().IsRegular() || fi.Size() != it.Size {
			continue
		}
		seen[it.SHA256] = true
		out = append(out, it)
	}
	return out, nil
}

func writeStoredRuntimeLabel(label, release string, items []api.RuntimeAsset) error {
	rec := api.StoredRuntimeLabel{
		Runtime:    label,
		Release:    release,
		RecordedAt: time.Now().UTC(),
		Items:      items,
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("encode runtime label %s: %w", label, err)
	}
	raw = append(raw, '\n')
	if err := writeFileAtomicSync(paths.RuntimeLabelFile(label), raw, 0o600, true, false); err != nil {
		return fmt.Errorf("write runtime label %s: %w", label, err)
	}
	return nil
}
