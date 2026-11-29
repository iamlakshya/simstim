package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// parseMacPowerStatus parses the output of `pmset -g batt` and `pmset -g` to
// detect mac-on-battery and mac-sleep-on (isolation spec 14.11.1, 18.4).
func parseMacPowerStatus(battOut, pmsetOut string) (onBattery, sleepOn bool) {
	if strings.Contains(battOut, "Battery Power") {
		onBattery = true
	}
	var sleepDisabled, hasSleepDisabled bool
	var sleepMinutes int
	var hasSleep bool
	for _, line := range strings.Split(pmsetOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "SleepDisabled":
			hasSleepDisabled = true
			sleepDisabled = fields[1] == "1"
		case "sleep":
			if n, err := strconv.Atoi(fields[1]); err == nil {
				hasSleep = true
				sleepMinutes = n
			}
		}
	}
	if hasSleep && sleepMinutes > 0 && (!hasSleepDisabled || !sleepDisabled) {
		sleepOn = true
	}
	return onBattery, sleepOn
}

// CachedHostHealth is the last observed health and drain state for a host,
// kept in CacheDir()/health.json so offline commands such as `host ls` can
// display health without dialling any host.
type CachedHostHealth struct {
	At       time.Time    `json:"at"`
	Draining string       `json:"draining,omitempty"`
	Health   []api.Health `json:"health,omitempty"`
}

func healthCachePath() string { return filepath.Join(CacheDir(), "health.json") }

// LoadHealthCache returns the cached per-host health map, or an empty map when
// absent or unreadable.
func LoadHealthCache() map[string]CachedHostHealth {
	b, err := os.ReadFile(healthCachePath())
	if err != nil {
		return map[string]CachedHostHealth{}
	}
	var out map[string]CachedHostHealth
	if err := json.Unmarshal(b, &out); err != nil || out == nil {
		return map[string]CachedHostHealth{}
	}
	return out
}

// SaveHostHealth stores the latest observed health and drain state for hostName.
func SaveHostHealth(hostName string, drain *api.DrainResult, items []api.Health) {
	hostName = strings.TrimSpace(hostName)
	if hostName == "" {
		return
	}
	cache := LoadHealthCache()
	entry := CachedHostHealth{
		At:     time.Now().UTC(),
		Health: CleanHealth(items),
	}
	if drain != nil && drain.Draining {
		entry.Draining = CleanLine(drain.Reason)
	}
	cache[hostName] = entry
	writeHealthCache(cache)
}

// UpdateCachedHostDrain updates the cached drain status for hostName after
// `host set <host> drain=...` without discarding other cached warnings.
func UpdateCachedHostDrain(hostName string, drain api.DrainResult) {
	hostName = strings.TrimSpace(hostName)
	if hostName == "" {
		return
	}
	cache := LoadHealthCache()
	entry := cache[hostName]
	entry.At = time.Now().UTC()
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
	writeHealthCache(cache)
}

func writeHealthCache(cache map[string]CachedHostHealth) {
	dir := CacheDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	b, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return
	}
	b = append(b, '\n')
	tmp, err := os.CreateTemp(dir, "health-*.tmp")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return
	}
	if err := os.Rename(tmpPath, healthCachePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(tmpPath)
	}
}
