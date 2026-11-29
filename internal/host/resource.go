package host

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
)

const (
	// resourceRefreshInterval forces a periodic tmpfs heartbeat write even when
	// CPU and memory are steady so ReadResourceStats knows the sampler is live.
	resourceRefreshInterval = 5 * time.Second
	// resourceStatsMaxAge bounds how old a runtime resource snapshot may be
	// before infoFrom ignores it as stale.
	resourceStatsMaxAge = 15 * time.Second
	// resourceMemDeltaBytes is the minimum memory change that triggers an
	// immediate stats write between heartbeats.
	resourceMemDeltaBytes = 1 << 20 // 1 MiB
)

// ResourceSnapshot holds the latest 1-second cgroup memory and CPU reading for
// a live session, written to paths.ResourceStats(id) on tmpfs.
type ResourceSnapshot struct {
	At            time.Time `json:"at"`
	MemoryCurrent int64     `json:"memory_current,omitempty"`
	CPUPercent    *float64  `json:"cpu_percent,omitempty"`
}

// ResourceSampler computes per-second cgroup CPU percentage from consecutive
// cpu.stat usage_usec readings and writes throttled snapshots to RuntimeDir().
// It is owned by a single tick goroutine (Holder.tick or Supervisor.tickLoop).
type ResourceSampler struct {
	prevUsec int64
	prevAt   time.Time
	hasPrev  bool

	lastSaved time.Time
	lastMem   int64
	lastCPU   float64
	lastHasCP bool
	hasSaved  bool
}

// ReadUnitCPUUsage reads cumulative CPU usage in microseconds (usage_usec)
// from a cgroup v2 directory's cpu.stat file.
func ReadUnitCPUUsage(dir string) (int64, bool) {
	if dir == "" {
		return 0, false
	}
	kv := readKeyed(filepath.Join(dir, "cpu.stat"))
	if kv == nil {
		return 0, false
	}
	v, ok := kv["usage_usec"]
	if !ok || v < 0 {
		return 0, false
	}
	return v, true
}

// Prime captures the initial cpu.stat usage_usec baseline when a session starts
// so the very first 1-second tick can report an accurate CPU percentage.
func (s *ResourceSampler) Prime(dir string, now time.Time) {
	if usec, ok := ReadUnitCPUUsage(dir); ok {
		s.prevUsec, s.prevAt, s.hasPrev = usec, now, true
	}
}

// Sample reads cpu.stat (and memory.current when memCurrent <= 0) from dir and
// returns a ResourceSnapshot with CPU% computed against the previous sample.
func (s *ResourceSampler) Sample(dir string, memCurrent int64, now time.Time) (ResourceSnapshot, bool) {
	if dir == "" {
		return ResourceSnapshot{}, false
	}
	if memCurrent <= 0 {
		memCurrent = readInt(filepath.Join(dir, "memory.current"))
	}
	var cpuPct *float64
	if usec, ok := ReadUnitCPUUsage(dir); ok {
		if s.hasPrev {
			dtUs := now.Sub(s.prevAt).Microseconds()
			du := usec - s.prevUsec
			if dtUs > 0 && du >= 0 {
				pct := math.Round(float64(du)*1000.0/float64(dtUs)) / 10.0
				cpuPct = &pct
			}
		}
		s.prevUsec, s.prevAt, s.hasPrev = usec, now, true
	}
	if memCurrent <= 0 && cpuPct == nil {
		return ResourceSnapshot{}, false
	}
	return ResourceSnapshot{
		At:            now.UTC(),
		MemoryCurrent: memCurrent,
		CPUPercent:    cpuPct,
	}, true
}

// Record samples dir and atomically updates paths.ResourceStats(id) when the
// reading changed or the heartbeat interval elapsed.
func (s *ResourceSampler) Record(id, dir string, memCurrent int64, now time.Time) {
	if id == "" || dir == "" {
		return
	}
	snap, ok := s.Sample(dir, memCurrent, now)
	if !ok || !s.shouldWrite(snap, now) {
		return
	}
	if err := writeResourceStats(id, snap); err != nil {
		return
	}
	s.lastSaved = now
	s.lastMem = snap.MemoryCurrent
	s.lastHasCP = snap.CPUPercent != nil
	if snap.CPUPercent != nil {
		s.lastCPU = *snap.CPUPercent
	}
	s.hasSaved = true
}

func (s *ResourceSampler) shouldWrite(snap ResourceSnapshot, now time.Time) bool {
	if !s.hasSaved {
		return true
	}
	if now.Sub(s.lastSaved) >= resourceRefreshInterval {
		return true
	}
	hasCP := snap.CPUPercent != nil
	if hasCP != s.lastHasCP {
		return true
	}
	if hasCP && math.Abs(*snap.CPUPercent-s.lastCPU) >= 0.1 {
		return true
	}
	diff := snap.MemoryCurrent - s.lastMem
	if diff < 0 {
		diff = -diff
	}
	return diff >= resourceMemDeltaBytes
}

func writeResourceStats(id string, snap ResourceSnapshot) error {
	dst := paths.ResourceStats(id)
	dir := filepath.Dir(dst)
	if err := paths.EnsurePrivateDir(dir); err != nil {
		return err
	}
	b, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("encode resource stats: %w", err)
	}
	tmp, err := os.CreateTemp(dir, id+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temp resource stats: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("write resource stats: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("chmod resource stats: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close resource stats: %w", err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace resource stats: %w", err)
	}
	return nil
}

// ReadResourceStats loads paths.ResourceStats(id) if present and fresh.
func ReadResourceStats(id string, now time.Time) (ResourceSnapshot, bool) {
	if id == "" {
		return ResourceSnapshot{}, false
	}
	b, err := os.ReadFile(paths.ResourceStats(id))
	if err != nil {
		return ResourceSnapshot{}, false
	}
	var snap ResourceSnapshot
	if json.Unmarshal(b, &snap) != nil || snap.At.IsZero() {
		return ResourceSnapshot{}, false
	}
	if now.Sub(snap.At) > resourceStatsMaxAge || snap.At.After(now.Add(time.Minute)) {
		return ResourceSnapshot{}, false
	}
	if snap.CPUPercent != nil {
		v := *snap.CPUPercent
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			snap.CPUPercent = nil
		}
	}
	return snap, true
}

// RemoveResourceStats removes the runtime resource snapshot for session id.
func RemoveResourceStats(id string) {
	if id != "" {
		_ = os.Remove(paths.ResourceStats(id))
	}
}

// sessionResources returns the live memory usage and CPU percentage for m,
// combining the direct cgroup memory read with the fresh 1-second snapshot
// written by the holder or supervisor.
func sessionResources(m *Manifest, state string, alive bool) (memCur int64, cpuPct *float64) {
	memCur = memoryCurrent(m.Run.Unit)
	if !alive {
		return memCur, nil
	}
	statsID := m.ID
	if m.SandboxOf != "" {
		statsID = m.SandboxOf
	}
	snap, ok := ReadResourceStats(statsID, time.Now())
	if !ok {
		return memCur, nil
	}
	if memCur <= 0 && snap.MemoryCurrent > 0 {
		memCur = snap.MemoryCurrent
	}
	if snap.CPUPercent != nil && !endedSessionState(state) {
		v := *snap.CPUPercent
		cpuPct = &v
	}
	return memCur, cpuPct
}

func endedSessionState(state string) bool {
	switch state {
	case StateExited, StateErrored, StateStopped, StateLost:
		return true
	default:
		return false
	}
}
