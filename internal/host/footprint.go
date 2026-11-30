package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/brand"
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

// DrainReasonPurge is the drain reason written during host.purge. While set,
// every start on the host (walled or unwalled) fails with "draining".
const DrainReasonPurge = "purge"

// DrainMark is the persisted contents of drain.json on the host.
type DrainMark struct {
	Reason string    `json:"reason"`
	Since  time.Time `json:"since"`
}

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

// placeLockWait is how long lockPlace waits for place.lock before returning
// busy. Tests shorten it.
var placeLockWait = 5 * time.Second

// lockPlace acquires an exclusive flock on paths.PlaceLock(), waiting up to
// placeLockWait before returning a busy error (isolation spec 14.10.2, 14.12).
func lockPlace() (unlock func(), err error) {
	if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(placeLockWait)
	for {
		f, err := os.OpenFile(paths.PlaceLock(), os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return nil, fmt.Errorf("lock host admission: %w", err)
		}
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() {
				_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		_ = f.Close()
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("lock host admission: %w", err)
		}
		if !time.Now().Before(deadline) {
			return nil, UserError("busy", "this host is busy with another start or purge", "Try again in a few seconds.")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// readDrainMark loads drain.json if present.
func readDrainMark() (DrainMark, bool) {
	b, err := os.ReadFile(paths.DrainFile())
	if err != nil {
		return DrainMark{}, false
	}
	var m DrainMark
	if json.Unmarshal(b, &m) != nil || strings.TrimSpace(m.Reason) == "" {
		return DrainMark{}, false
	}
	return m, true
}

// writeDrainMark atomically writes drain.json with the given reason.
// Callers must hold lockPlace.
func writeDrainMark(reason string) error {
	if err := paths.EnsurePrivateDir(paths.StateDir()); err != nil {
		return err
	}
	doc := DrainMark{Reason: strings.TrimSpace(reason), Since: time.Now().UTC()}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode drain mark: %w", err)
	}
	b = append(b, '\n')
	return writeFileAtomic(paths.DrainFile(), b, 0o600)
}

// clearDrainMark removes drain.json if present. Callers must hold lockPlace.
func clearDrainMark() error {
	err := os.Remove(paths.DrainFile())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove drain mark: %w", err)
	}
	return nil
}

// checkDrain refuses new starts when the host is draining. A drain mark with
// reason "purge" refuses every start, walled or not (isolation spec 14.12);
// other drain reasons refuse walled sandboxes (isolation spec 14.11.3).
func checkDrain(walled bool) error {
	// Fast path when drain.json does not exist and StateDir has not even been
	// created yet: avoid creating StateDir on read-only checks.
	if _, err := os.Stat(paths.DrainFile()); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	unlock, err := lockPlace()
	if err != nil {
		return err
	}
	defer unlock()
	m, ok := readDrainMark()
	if !ok {
		return nil
	}
	if m.Reason == DrainReasonPurge {
		return UserError("draining", "this host is being purged, so it takes no new sessions",
			"Wait for the purge to finish.")
	}
	if walled {
		return UserError("draining", fmt.Sprintf("this host is draining (%s), so it takes no new sandboxes", m.Reason),
			brand.Name+" host set <host> drain=off, or pick another host")
	}
	return nil
}

// RecordFootprint appends an entry to footprint.json if no entry with the same
// kind, target and path is already recorded, preserving the original pre-change
// state so purge can undo it accurately (isolation spec 14.12).
func RecordFootprint(e FootprintEntry) error {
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
	lf, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("lock footprint ledger: %w", err)
	}
	defer lf.Close()
	if err := unix.Flock(int(lf.Fd()), unix.LOCK_EX); err != nil {
		return fmt.Errorf("lock footprint ledger: %w", err)
	}
	defer func() { _ = unix.Flock(int(lf.Fd()), unix.LOCK_UN) }()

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
	return writeFileAtomic(paths.FootprintFile(), b, 0o600)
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

func writeFileAtomic(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, filepath.Base(dst)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", dst, err)
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod %s: %w", dst, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", dst, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", dst, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		return fmt.Errorf("replace %s: %w", dst, err)
	}
	cleanup = false
	return nil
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
