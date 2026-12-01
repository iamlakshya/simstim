package wall

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

// ProbeDrivers runs every driver's probe in strongest-level-first order.
func ProbeDrivers(ctx context.Context, ds []Driver) []Probe {
	ordered := SortDrivers(ds)
	out := make([]Probe, 0, len(ordered))
	for _, d := range ordered {
		out = append(out, d.Probe(ctx))
	}
	return out
}

// ToAPIProbes turns a slice of Probe values into wire api.WallProbe values.
// The returned slice is always non-nil, so JSON output never holds null.
func ToAPIProbes(probes []Probe) []api.WallProbe {
	out := make([]api.WallProbe, 0, len(probes))
	for _, p := range probes {
		out = append(out, p.ToAPI())
	}
	return out
}

// cachedProbes is the on-disk format of StateDir()/walls.json (isolation spec 5.1).
type cachedProbes struct {
	BootID        string  `json:"boot_id"`
	HelperVersion string  `json:"helper_version"`
	Probes        []Probe `json:"probes"`
}

// ReadCache reads cached driver probes from path when both bootID and
// helperVersion match the cached record.
func ReadCache(path, bootID, helperVersion string) ([]Probe, bool) {
	if helperVersion == "" {
		return nil, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var c cachedProbes
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, false
	}
	if c.HelperVersion != helperVersion || c.BootID != bootID {
		return nil, false
	}
	if c.Probes == nil {
		return []Probe{}, true
	}
	return c.Probes, true
}

// WriteCache atomically writes probes to path under an advisory file lock,
// keyed by bootID and helperVersion.
func WriteCache(path, bootID, helperVersion string, probes []Probe) error {
	if probes == nil {
		probes = []Probe{}
	}
	dir := filepath.Dir(path)
	if err := paths.EnsurePrivateDir(dir); err != nil {
		return fmt.Errorf("prepare probe cache directory: %w", err)
	}
	lockCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	unlock, err := LockFile(lockCtx, path+".lock", true)
	if err != nil {
		return fmt.Errorf("lock probe cache: %w", err)
	}
	defer unlock()
	return WriteJSONAtomic(path, cachedProbes{
		BootID:        bootID,
		HelperVersion: helperVersion,
		Probes:        probes,
	}, 0o600)
}
