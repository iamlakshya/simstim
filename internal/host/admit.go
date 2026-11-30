package host

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
)

const startingReservationWindow = 2 * time.Minute

// admitMemoryLimit returns the host's total memory available for sessions.
// Tests may override it to exercise no_room refusals deterministically.
var admitMemoryLimit = DefaultMemoryMax

// unitCgroupExists reports whether a systemd unit's cgroup directory currently
// exists under the session slice. Tests may override it to exercise systemd
// cgroup presence without a live user manager.
var unitCgroupExists = func(unit string) bool {
	if unit == "" {
		return false
	}
	return exists(filepath.Join(sliceCgroup(), unit))
}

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
	if mem <= 0 {
		mem = m.Limits.MemoryAsked
	}
	if isMicroVM(m) {
		if mem <= 0 {
			mem = 1 << 30
		}
		if isNitro(m) {
			if mib, err := nitro.NormalizeMemoryMiB(mem); err == nil {
				mem = mib << 20
			}
		}
		return chv.UnitMemoryMax(mem)
	}
	if mem < 0 {
		return 0
	}
	return mem
}

func countsTowardAdmission(other *Manifest, boot string, now time.Time) bool {
	if other == nil || other.SandboxOf != "" {
		return false
	}
	if boot != "" && other.Run.BootID != "" && other.Run.BootID != boot {
		return false
	}
	// Ended sessions do not reserve room even when their holder or supervisor
	// unit stays open for inspection or resume. A live error reported through
	// OSC 7501 or OSC 133 keeps the session running and still reserves room.
	if api.StatusEnded(other.Status.State, other.Status.Source) {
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
	if other.Run.Unit == "" && alive(other.ID) {
		return true
	}
	return false
}

// reservedSandboxFootprint sums the memory reserved by active and
// recently-starting sessions (declared memory for walled sandboxes, live
// memory usage for unwalled sessions) and counts those walled sandboxes for
// the current boot (isolation spec 14.10.3 step 5).
//
// Admission callers (admitSandbox) must hold lockPlace so reservations are
// serialised. Facts calls this without lockPlace for a fast, read-only
// snapshot that agrees with admission on which sessions reserve room.
func reservedSandboxFootprint(boot, excludeID string, now time.Time) (reserved int64, sandboxes int) {
	entries, err := os.ReadDir(paths.SessionsDir())
	if err != nil {
		return 0, 0
	}
	for _, e := range entries {
		if !e.IsDir() || e.Name() == excludeID {
			continue
		}
		other, err := LoadManifest(e.Name())
		if err != nil || !countsTowardAdmission(other, boot, now) {
			continue
		}
		if isWalled(other) {
			sandboxes++
			if mem := sandboxDeclaredMemory(other); mem > 0 {
				reserved += mem
			}
		} else {
			reserved += memoryCurrent(other.Run.Unit)
		}
	}
	return reserved, sandboxes
}

type admitOptions struct {
	Verb              string
	Count             int
	Admitted          int
	SourceReclaimable int64
}

// admitSandbox checks drain state and available session memory under place.lock
// and writes m's manifest with limits.declared and state=starting as its
// reservation before releasing the lock (isolation spec 14.10.3).
func admitSandbox(m *Manifest) error {
	return admitSandboxWith(m, admitOptions{Verb: "new", Count: 1})
}

func admitSandboxWith(m *Manifest, opts admitOptions) error {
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
			brand.Name+" host set <host> drain=off, or pick another host")
	}

	now := time.Now().UTC()
	boot := BootID()
	needed := sandboxDeclaredMemory(m)
	limit := admitMemoryLimit()
	if limit > 0 && needed > 0 {
		reserved, _ := reservedSandboxFootprint(boot, m.ID, now)
		room := limit - reserved
		if needed > room {
			avail := max(room, 0)
			microVM := isMicroVM(m)
			hint := api.NoRoomHint(api.NoRoomHintOptions{
				Verb:              opts.Verb,
				Count:             opts.Count,
				Started:           opts.Admitted,
				Avail:             avail,
				Needed:            needed,
				MicroVM:           microVM,
				SourceReclaimable: opts.SourceReclaimable,
			})
			e := UserError(api.CodeNoRoom,
				fmt.Sprintf("this host has %s of room left for sessions, and %s needs %s", gibText(avail), m.Name, gibText(needed)),
				hint)
			e.Data, _ = json.Marshal(api.NoRoomData{
				Avail:   avail,
				Needed:  needed,
				MicroVM: microVM,
			})
			return e
		}
	}

	if err := checkNitroAdmission(m, boot, now, needed); err != nil {
		return err
	}

	m.Limits.Declared = needed
	m.Run.BootID = boot
	m.Status = Status{State: StateStarting, Since: now, Reason: "admitted"}
	if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
		return err
	}
	return m.Save()
}
