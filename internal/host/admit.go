package host

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

const startingReservationWindow = 2 * time.Minute

// admitMemoryLimit returns the host's total memory available for sessions.
// Tests may override it to exercise no_room refusals deterministically.
var admitMemoryLimit = DefaultMemoryMax

// sandboxDeclaredMemory returns the memory reservation a sandbox requires for
// host admission, including the microvm VMM overhead (isolation spec 14.10.3,
// 20.10).
func sandboxDeclaredMemory(m *Manifest) int64 {
	if m == nil {
		return 0
	}
	if m.Limits.Declared > 0 {
		return m.Limits.Declared
	}
	mem := m.Limits.MemoryMax
	if isMicroVM(m) {
		if mem <= 0 {
			mem = 1 << 30
		}
		return chv.UnitMemoryMax(mem)
	}
	return mem
}

func unitCgroupExists(unit string) bool {
	if unit == "" {
		return false
	}
	return exists(filepath.Join(sliceCgroup(), unit))
}

func countsTowardAdmission(other *Manifest, boot string, now time.Time) bool {
	if other == nil || other.SandboxOf != "" {
		return false
	}
	if boot != "" && other.Run.BootID != "" && other.Run.BootID != boot {
		return false
	}
	if other.Run.Unit != "" && unitCgroupExists(other.Run.Unit) {
		return true
	}
	if other.Status.State == StateStarting {
		ref := other.UpdatedAt
		if ref.IsZero() {
			ref = other.Status.Since
		}
		if !ref.IsZero() && now.Sub(ref) < startingReservationWindow {
			return true
		}
	}
	if other.Run.Unit == "" &&
		other.Status.State != StateExited &&
		other.Status.State != StateErrored &&
		other.Status.State != StateStopped &&
		other.Status.State != StateLost &&
		alive(other.ID) {
		return true
	}
	return false
}

// reservedMemoryLocked sums the declared memory of active and recently-starting
// sandboxes plus live memory usage of unwalled sessions for the current boot
// (isolation spec 14.10.3 step 5). Callers must hold lockPlace.
func reservedMemoryLocked(boot, excludeID string, now time.Time) int64 {
	entries, err := os.ReadDir(paths.SessionsDir())
	if err != nil {
		return 0
	}
	var total int64
	for _, e := range entries {
		if !e.IsDir() || e.Name() == excludeID {
			continue
		}
		other, err := LoadManifest(e.Name())
		if err != nil || !countsTowardAdmission(other, boot, now) {
			continue
		}
		if isWalled(other) {
			total += sandboxDeclaredMemory(other)
		} else {
			total += memoryCurrent(other.Run.Unit)
		}
	}
	return total
}

// admitSandbox checks drain state and available session memory under place.lock
// and writes m's manifest with limits.declared and state=starting as its
// reservation before releasing the lock (isolation spec 14.10.3).
func admitSandbox(m *Manifest) error {
	unlock, err := lockPlace()
	if err != nil {
		return err
	}
	defer unlock()

	if dm, ok := readDrainMark(); ok {
		if dm.Reason == DrainReasonPurge {
			return UserError("draining", "this host is being purged, so it takes no new sessions",
				"Wait for the purge to finish.")
		}
		return UserError("draining", fmt.Sprintf("this host is draining (%s), so it takes no new sandboxes", dm.Reason),
			"Undrain the host or pick another host.")
	}

	now := time.Now().UTC()
	boot := BootID()
	needed := sandboxDeclaredMemory(m)
	limit := admitMemoryLimit()
	if limit > 0 && needed > 0 {
		reserved := reservedMemoryLocked(boot, m.ID, now)
		room := limit - reserved
		if needed > room {
			avail := max(room, 0)
			return UserError("no_room",
				fmt.Sprintf("this host has %s of room left for sessions, and %s needs %s", gibText(avail), m.Name, gibText(needed)),
				"Stop a session you do not need, or fork with fewer copies.")
		}
	}

	m.Limits.Declared = needed
	m.Run.BootID = boot
	m.Status = Status{State: StateStarting, Since: now, Reason: "admitted"}
	if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
		return err
	}
	return m.Save()
}
