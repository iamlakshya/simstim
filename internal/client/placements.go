package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	// PlacementInFlightWindow is how long a local auto placement reserves room
	// for parallel starts on this laptop (isolation spec 14.10.5).
	PlacementInFlightWindow = 60 * time.Second
	// PlacementPenaltyWindow is how long recent auto placements count toward
	// the imbalance penalty (>50% of >=4 placements in 10 min, spec 14.10.5).
	PlacementPenaltyWindow = 10 * time.Minute
	maxPlacementsBytes     = 1 << 20
)

// Placement is one auto-placement entry recorded in ~/.cache/<name>/placements.json.
type Placement struct {
	ID     string    `json:"id"`
	Host   string    `json:"host"`
	Memory int64     `json:"memory"`
	At     time.Time `json:"at"`
}

type placementsDoc struct {
	Version int         `json:"v"`
	Entries []Placement `json:"entries"`
}

func (s *Store) placementsPath() string     { return filepath.Join(s.CacheDir(), "placements.json") }
func (s *Store) placementsLockPath() string { return filepath.Join(s.CacheDir(), "placements.lock") }

// LoadPlacements reads non-expired auto placements (within PlacementPenaltyWindow)
// under the store's placements lock.
func (s *Store) LoadPlacements(ctx context.Context) ([]Placement, error) {
	var out []Placement
	err := s.withPlacementsLocked(ctx, func(entries []Placement, _ time.Time) ([]Placement, bool, error) {
		out = append([]Placement(nil), entries...)
		return entries, false, nil
	})
	return out, err
}

// LoadPlacements reads non-expired auto placements (within PlacementPenaltyWindow)
// under the placements lock for the store carried in ctx (or the default store).
func LoadPlacements(ctx context.Context) ([]Placement, error) {
	return storeFromContext(ctx).LoadPlacements(ctx)
}

// ReservePlacement appends one placement entry to placements.json under s's
// file lock before calling `new` on host (isolation spec 14.10.5).
func (s *Store) ReservePlacement(ctx context.Context, host string, memory int64) (Placement, error) {
	var p Placement
	err := s.withPlacementsLocked(ctx, func(entries []Placement, now time.Time) ([]Placement, bool, error) {
		p = Placement{
			ID:     newPlacementID(),
			Host:   host,
			Memory: max(memory, 0),
			At:     now.UTC(),
		}
		return append(entries, p), true, nil
	})
	return p, err
}

// ReservePlacement appends one placement entry to placements.json under the
// file lock for the store carried in ctx (or the default store).
func ReservePlacement(ctx context.Context, host string, memory int64) (Placement, error) {
	return storeFromContext(ctx).ReservePlacement(ctx, host, memory)
}

// CancelPlacement removes placement id from placements.json under s's file
// lock when admission refuses or starting fails.
func (s *Store) CancelPlacement(ctx context.Context, id string) error {
	if id == "" {
		return nil
	}
	return s.withPlacementsLocked(ctx, func(entries []Placement, _ time.Time) ([]Placement, bool, error) {
		out := make([]Placement, 0, len(entries))
		removed := false
		for _, e := range entries {
			if e.ID == id {
				removed = true
				continue
			}
			out = append(out, e)
		}
		return out, removed, nil
	})
}

// CancelPlacement removes placement id from placements.json under the file
// lock for the store carried in ctx (or the default store).
func CancelPlacement(ctx context.Context, id string) error {
	return storeFromContext(ctx).CancelPlacement(ctx, id)
}

func (s *Store) withPlacementsLocked(ctx context.Context, fn func(entries []Placement, now time.Time) (next []Placement, save bool, err error)) error {
	dir := s.CacheDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("make %s: %w", dir, err)
	}
	unlock, err := lockPathContext(ctx, s.placementsLockPath(), 5*time.Second, true)
	if err != nil {
		return fmt.Errorf("lock placements: %w", err)
	}
	defer unlock()

	now := s.now()
	rawEntries, err := s.readPlacementsUnlocked()
	if err != nil {
		return err
	}
	entries := prunePlacements(rawEntries, now)
	next, save, err := fn(entries, now)
	if err != nil {
		return err
	}
	if !save {
		return nil
	}
	return s.writePlacementsUnlocked(ctx, prunePlacements(next, now))
}

func (s *Store) readPlacementsUnlocked() ([]Placement, error) {
	p := s.placementsPath()
	b, err := readBoundedRegularFile(p, maxPlacementsBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read placements %s: %w", p, err)
	}
	var doc placementsDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("parse placements %s: %w", p, err)
	}
	return doc.Entries, nil
}

func (s *Store) writePlacementsUnlocked(ctx context.Context, entries []Placement) error {
	if entries == nil {
		entries = []Placement{}
	}
	b, err := json.MarshalIndent(placementsDoc{Version: 1, Entries: entries}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode placements: %w", err)
	}
	b = append(b, '\n')
	if err := writePrivateAtomicContext(ctx, s.placementsPath(), b); err != nil {
		return fmt.Errorf("write placements: %w", err)
	}
	return nil
}

func prunePlacements(entries []Placement, now time.Time) []Placement {
	if len(entries) == 0 {
		return nil
	}
	cutoff := now.Add(-PlacementPenaltyWindow)
	out := make([]Placement, 0, len(entries))
	for _, e := range entries {
		if e.Host == "" || e.At.Before(cutoff) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func inFlightByHost(entries []Placement, now time.Time) (mem map[string]int64, count map[string]int) {
	mem = map[string]int64{}
	count = map[string]int{}
	cutoff := now.Add(-PlacementInFlightWindow)
	for _, e := range entries {
		if e.At.Before(cutoff) {
			continue
		}
		mem[e.Host] += max(e.Memory, 0)
		count[e.Host]++
	}
	return mem, count
}

func recentWindowCounts(entries []Placement, now time.Time) (counts map[string]int, total int) {
	counts = map[string]int{}
	cutoff := now.Add(-PlacementPenaltyWindow)
	for _, e := range entries {
		if e.At.Before(cutoff) {
			continue
		}
		counts[e.Host]++
		total++
	}
	return counts, total
}

func newPlacementID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
