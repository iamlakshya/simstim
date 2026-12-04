package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
)

// Footprint kinds recorded in footprint.json before the helper changes
// anything outside its own folders (isolation spec 14.12).
const (
	FootprintLinger   = "linger"
	FootprintUnit     = "unit"
	FootprintSlice    = "slice"
	FootprintTerminfo = "terminfo"
)

// footprintLockWait bounds how long RecordFootprint waits to acquire the
// footprint ledger lock before returning busy. Tests may shorten it.
var footprintLockWait = 5 * time.Second

// FootprintEntry is one change the host helper made outside its own folders.
// Entries are undone newest-first during host.purge (isolation spec 14.12).
type FootprintEntry struct {
	Kind   string    `json:"kind"`
	Target string    `json:"target"`
	Path   string    `json:"path,omitempty"`
	Before string    `json:"before"`
	At     time.Time `json:"at"`
}

type footprintDoc struct {
	Version int              `json:"v"`
	Entries []FootprintEntry `json:"entries"`
}

// RecordFootprint appends an entry to footprint.json if no entry with the same
// kind, target and path is already recorded, preserving the original pre-change
// state so purge can undo it accurately (isolation spec 14.12).
func RecordFootprint(e FootprintEntry) error {
	return RecordFootprintContext(context.Background(), e)
}

// RecordFootprintContext appends an entry to footprint.json while respecting
// ctx cancellation and footprintLockWait on the ledger lock.
func RecordFootprintContext(ctx context.Context, e FootprintEntry) error {
	if strings.TrimSpace(e.Kind) == "" || strings.TrimSpace(e.Target) == "" {
		return nil
	}
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
		return err
	}
	lockPath := paths.FootprintFile() + ".lock"
	unlock, err := acquireFlockWithContext(ctx, lockPath, true, footprintLockWait,
		"another host setup or purge is updating the footprint ledger")
	if err != nil {
		return err
	}
	defer unlock()

	entries, err := readFootprintEntries()
	if err != nil {
		return err
	}
	for _, existing := range entries {
		if existing.Kind == e.Kind && existing.Target == e.Target && existing.Path == e.Path {
			return nil
		}
	}
	entries = append(entries, e)
	b, err := json.MarshalIndent(footprintDoc{Version: 1, Entries: entries}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode footprint ledger: %w", err)
	}
	b = append(b, '\n')
	return writeFileAtomicSync(paths.FootprintFile(), b, 0o600, true, false)
}

// LoadFootprint reads all entries recorded in footprint.json. Missing files
// return nil, nil.
func LoadFootprint() ([]FootprintEntry, error) {
	return readFootprintEntries()
}

func readFootprintEntries() ([]FootprintEntry, error) {
	b, err := os.ReadFile(paths.FootprintFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read footprint ledger: %w", err)
	}
	var doc footprintDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("parse footprint ledger: %w", err)
	}
	return doc.Entries, nil
}

// terminfoFilesUnder returns the sorted list of regular files under dir
// (typically ~/.terminfo/<bucket>/<entry>). Returns nil when dir does not exist.
func terminfoFilesUnder(dir string) []string {
	buckets, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, b := range buckets {
		p := filepath.Join(dir, b.Name())
		if !b.IsDir() {
			out = append(out, p)
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				out = append(out, filepath.Join(p, e.Name()))
			}
		}
	}
	slices.Sort(out)
	return out
}

// removeEmptyParents removes empty directories starting at dir and walking up
// while strictly below stopAt (never removing stopAt itself).
func removeEmptyParents(dir, stopAt string) {
	stopClean := filepath.Clean(stopAt)
	cur := filepath.Clean(dir)
	for cur != "" && cur != "/" && cur != "." && cur != stopClean {
		if !strings.HasPrefix(cur, stopClean+string(filepath.Separator)) {
			break
		}
		if err := os.Remove(cur); err != nil {
			break
		}
		cur = filepath.Dir(cur)
	}
}
