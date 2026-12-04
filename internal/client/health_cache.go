package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

const (
	healthCacheMaxBytes = 4 << 20 // 4 MiB
	healthCacheLockWait = 5 * time.Second
)

var (
	healthCacheMu         sync.Mutex
	errHealthCacheCorrupt = errors.New("health cache corrupt or oversized")
)

// CachedHostHealth is the last observed health and drain state for a host,
// kept in CacheDir()/health.json so offline commands such as `host ls` can
// display health without dialling any host.
type CachedHostHealth struct {
	At       time.Time    `json:"at"`
	Draining string       `json:"draining,omitempty"`
	Health   []api.Health `json:"health,omitempty"`
}

func (s *Store) healthCachePath() string { return filepath.Join(s.CacheDir(), "health.json") }

func loadHealthCacheStrict(p string) (map[string]CachedHostHealth, error) {
	b, err := readBoundedRegularFile(p, healthCacheMaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]CachedHostHealth{}, nil
	}
	if err != nil {
		if errors.Is(err, errFileTooLarge) {
			return nil, fmt.Errorf("health cache %s: %w: %w", p, errHealthCacheCorrupt, err)
		}
		return nil, fmt.Errorf("read health cache %s: %w", p, err)
	}
	var out map[string]CachedHostHealth
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("decode health cache %s: %w: %w", p, errHealthCacheCorrupt, err)
	}
	if out == nil {
		out = map[string]CachedHostHealth{}
	}
	return out, nil
}

// LoadHealthCache returns the cached per-host health map under s, or an empty
// map when absent or unreadable.
func (s *Store) LoadHealthCache() map[string]CachedHostHealth {
	out, err := loadHealthCacheStrict(s.healthCachePath())
	if err != nil {
		DebugLog().Debug("health cache unreadable", "err", err)
		return map[string]CachedHostHealth{}
	}
	return out
}

// LoadHealthCache returns the cached per-host health map, or an empty map when
// absent or unreadable.
func LoadHealthCache() map[string]CachedHostHealth {
	return DefaultStore().LoadHealthCache()
}

// SaveHostHealth stores the latest observed health and drain state for hostName
// under s.
func (s *Store) SaveHostHealth(hostName string, drain *api.DrainResult, items []api.Health) {
	hostName = strings.TrimSpace(hostName)
	if hostName == "" {
		return
	}
	if err := s.updateHealthCache(func(cache map[string]CachedHostHealth) {
		entry := CachedHostHealth{
			At:     s.now().UTC(),
			Health: CleanHealth(items),
		}
		if drain != nil && drain.Draining {
			entry.Draining = CleanLine(drain.Reason)
		}
		cache[hostName] = entry
	}); err != nil {
		DebugLog().Debug("save host health failed", "host", hostName, "err", err)
	}
}

// SaveHostHealth stores the latest observed health and drain state for hostName.
func SaveHostHealth(hostName string, drain *api.DrainResult, items []api.Health) {
	DefaultStore().SaveHostHealth(hostName, drain, items)
}

// UpdateCachedHostDrain updates the cached drain status for hostName under s
// without discarding other cached warnings.
func (s *Store) UpdateCachedHostDrain(hostName string, drain api.DrainResult) {
	hostName = strings.TrimSpace(hostName)
	if hostName == "" {
		return
	}
	if err := s.updateHealthCache(func(cache map[string]CachedHostHealth) {
		entry := cache[hostName]
		entry.At = s.now().UTC()
		var filtered []api.Health
		for _, h := range entry.Health {
			if h.ID != "drain" {
				filtered = append(filtered, h)
			}
		}
		if drain.Draining {
			entry.Draining = CleanLine(drain.Reason)
			filtered = append([]api.Health{{
				ID:       "drain",
				Severity: api.HealthBlocksNew,
				Text:     fmt.Sprintf("draining (%s)", api.CleanText(drain.Reason, 200)),
				Try:      brand.Name + " host set " + ShellQuote(hostName) + " drain=off",
			}}, filtered...)
		} else {
			entry.Draining = ""
		}
		entry.Health = filtered
		cache[hostName] = entry
	}); err != nil {
		DebugLog().Debug("update cached host drain failed", "host", hostName, "err", err)
	}
}

// UpdateCachedHostDrain updates the cached drain status for hostName after
// `host set <host> drain=...` without discarding other cached warnings.
func UpdateCachedHostDrain(hostName string, drain api.DrainResult) {
	DefaultStore().UpdateCachedHostDrain(hostName, drain)
}

func (s *Store) updateHealthCache(edit func(map[string]CachedHostHealth)) error {
	healthCacheMu.Lock()
	defer healthCacheMu.Unlock()

	p := s.healthCachePath()
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("make %s: %w", dir, err)
	}
	unlock, err := lockPath(p+".lock", healthCacheLockWait, true)
	if err != nil {
		return fmt.Errorf("lock health cache: %w", err)
	}
	defer unlock()

	cache, err := loadHealthCacheStrict(p)
	if err != nil {
		if !errors.Is(err, errHealthCacheCorrupt) {
			return err
		}
		DebugLog().Debug("resetting corrupt health cache", "path", p, "err", err)
		cache = map[string]CachedHostHealth{}
	}
	edit(cache)
	b, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return fmt.Errorf("encode health cache: %w", err)
	}
	b = append(b, '\n')
	if int64(len(b)) > healthCacheMaxBytes {
		return fmt.Errorf("health cache exceeds %d byte cap (%d bytes)", healthCacheMaxBytes, len(b))
	}
	return writeFileAtomic(p, b)
}

// FormatHealthSummary returns a concise single-line summary of non-ok health
// items for `host ls` and the launcher host row, or "" when healthy.
func FormatHealthSummary(items []api.Health) string {
	if len(items) == 0 {
		return ""
	}
	var drainingText string
	var blocks []string
	warns := 0
	for _, h := range items {
		switch h.Severity {
		case api.HealthBlocksNew:
			if h.ID == "drain" {
				drainingText = h.Text
			} else {
				blocks = append(blocks, h.ID)
			}
		case api.HealthWarn:
			warns++
		}
	}
	var parts []string
	if drainingText != "" {
		parts = append(parts, drainingText)
	}
	if len(blocks) > 0 {
		parts = append(parts, "blocked: "+strings.Join(blocks, ", "))
	}
	if warns == 1 {
		parts = append(parts, "1 warning")
	} else if warns > 1 {
		parts = append(parts, fmt.Sprintf("%d warnings", warns))
	}
	return strings.Join(parts, ", ")
}
