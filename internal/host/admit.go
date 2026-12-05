package host

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/sandbox"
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
		return sandbox.MicroVMUnitMemoryMax(mem)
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
func reservedSandboxFootprint(boot, excludeID string, now time.Time) (reserved int64, sandboxes int) {
	reserved, sandboxes, _ = scanReservedSandboxFootprint(boot, excludeID, now)
	return reserved, sandboxes
}

// scanReservedSandboxFootprint computes the same reservation totals as
// reservedSandboxFootprint and also reports directory-read or corrupt-manifest
// failures instead of silently treating unreadable sessions as zero usage.
// Absence of SessionsDir or a concurrently deleted manifest contributes zero.
//
// Admission callers (admitSandbox) must hold lockPlace so reservations are
// serialised and must refuse admission when err is non-nil. Facts calls this
// without lockPlace and surfaces any err as an explicit health warning.
func scanReservedSandboxFootprint(boot, excludeID string, now time.Time) (reserved int64, sandboxes int, err error) {
	manifests, scanErr := scanSessionManifests(excludeID)
	for _, other := range manifests {
		if !countsTowardAdmission(other, boot, now) {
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
	return reserved, sandboxes, scanErr
}

type admitOptions struct {
	Verb              string
	Count             int
	Admitted          int
	SourceReclaimable int64
	Need              *api.Need
	SkipDrain         bool
	DryRun            bool
	Deferred          bool
	StatusReason      string
	Footprint         *admitFootprintIndex
}

// isAdmissionRefusal reports whether code is a structured admission refusal
// whose hint and Data payload must be returned verbatim to the client.
func isAdmissionRefusal(code string) bool {
	switch code {
	case api.CodeNoRoom, api.CodeDraining, api.CodeLevelBelow, api.CodeRuntimeMissing, "busy":
		return true
	}
	return false
}

// admitSandbox checks drain state, need requirements and available session
// memory under place.lock and writes m's manifest with limits.declared and
// state=starting as its reservation before releasing the lock (spec 14.10.3).
func admitSandbox(m *Manifest) error {
	return admitSandboxWith(m, admitOptions{Verb: "new", Count: 1})
}

func admitSandboxWith(m *Manifest, opts admitOptions) error {
	unlock, err := lockPlace()
	if err != nil {
		return err
	}
	defer unlock()

	now := time.Now().UTC()
	boot := BootID()
	limit := admitMemoryLimit()
	var (
		scanned   bool
		reserved  int64
		sandboxes int
		scanErr   error
	)
	footprint := func() (int64, int, error) {
		if !scanned {
			if opts.Footprint != nil {
				opts.Footprint.initLocked(boot, now)
				reserved, sandboxes, scanErr = opts.Footprint.totalsExcluding(m.ID)
			} else {
				reserved, sandboxes, scanErr = scanReservedSandboxFootprint(boot, m.ID, now)
			}
			scanned = true
		}
		return reserved, sandboxes, scanErr
	}
	freshFacts := func() api.HostFacts {
		res, cnt, ferr := footprint()
		return buildFactsSnapshot(boot, limit, res, cnt, now, ferr)
	}

	if e := checkAdmitDrain(opts); e != nil {
		attachFactsData(e, freshFacts())
		return e
	}

	if err := checkAdmitNeeds(opts.Need, freshFacts); err != nil {
		return err
	}

	needed := sandboxAdmissionMemory(m, opts.Need)
	if err := checkAdmitMemoryRoom(m, opts, boot, limit, needed, now, footprint); err != nil {
		return err
	}

	if err := checkNitroAdmissionWith(m, boot, now, needed, opts.Footprint); err != nil {
		return err
	}
	if err := checkSlotAdmission(m); err != nil {
		return err
	}

	if isWalled(m) && m.SandboxOf == "" {
		lockedDown, lerr := hostLockdownState()
		if lerr != nil {
			return UserError("lockdown_unreadable", "cannot read host lockdown state: "+lerr.Error(), "Check permissions on lockdown.json in the host state folder.")
		}
		if !opts.DryRun {
			if _, serr := SyncManifestLockdown(m, lockedDown); serr != nil {
				return serr
			}
		}
	}

	if opts.DryRun {
		return nil
	}

	if opts.Deferred {
		if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
			return err
		}
		if err := paths.EnsurePrivateDir(paths.StageDir(m.ID)); err != nil {
			return err
		}
		m.Status = Status{State: StateStopped, Since: m.CreatedAt, Reason: "waiting for laptop files"}
		return m.Save()
	}

	reason := strings.TrimSpace(opts.StatusReason)
	if reason == "" {
		reason = "admitted"
	}
	m.Limits.Declared = needed
	m.Run.BootID = boot
	m.Status = Status{State: StateStarting, Since: now, Reason: reason}
	if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
		return err
	}
	if err := m.Save(); err != nil {
		return err
	}
	opts.Footprint.recordAdmittedLocked(m, now)
	return nil
}

func checkAdmitMemoryRoom(m *Manifest, opts admitOptions, boot string, limit, needed int64, now time.Time, footprint func() (int64, int, error)) error {
	if limit <= 0 || needed <= 0 {
		return nil
	}
	res, cnt, ferr := footprint()
	if ferr != nil {
		return UserError("host_unreadable",
			"cannot verify active session reservations: "+ferr.Error(),
			"Check permissions and manifests under "+homeRel(paths.SessionsDir(), "")+", then try again.")
	}
	room := limit - res
	if needed <= room {
		return nil
	}
	avail := max(room, 0)
	microVM := isMicroVM(m)
	hint := sandbox.NoRoomHint(sandbox.NoRoomHintOptions{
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
	fresh := buildFactsSnapshot(boot, limit, res, cnt, now, nil)
	e.Data, _ = json.Marshal(api.NoRoomData{
		Avail:   avail,
		Needed:  needed,
		MicroVM: microVM,
		Facts:   &fresh,
	})
	return e
}

// publishUnwalledManifest re-checks the host drain mark (including an active
// purge) and saves an unwalled session's manifest under place.lock so it
// cannot appear after a concurrent Purge enumeration.
func publishUnwalledManifest(m *Manifest, skipDrain bool, prepare func() error) error {
	unlock, err := lockPlace()
	if err != nil {
		return err
	}
	defer unlock()
	if pe := checkDrainLocked(false, skipDrain); pe != nil {
		return pe
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
		return err
	}
	if prepare != nil {
		if err := prepare(); err != nil {
			return err
		}
	}
	if err := m.Save(); err != nil {
		return err
	}
	_, _ = bumpPlaceGenLocked()
	return nil
}

func checkAdmitNeeds(need *api.Need, freshFacts func() api.HostFacts) error {
	if need == nil {
		return nil
	}
	if len(need.Runtime) > 0 {
		if missing, ok := checkNeedRuntimes(need.Runtime); !ok {
			e := UserError(api.CodeRuntimeMissing,
				fmt.Sprintf("runtime artefact %s is not installed on this host", shortDigestLabel(missing)),
				brand.Name+" host prepare <host>")
			attachFactsData(e, freshFacts())
			return e
		}
	}
	if strings.TrimSpace(need.MinLevel) != "" {
		minLevel := strings.ToLower(strings.TrimSpace(need.MinLevel))
		needRank, valid := admitLevelRank(minLevel)
		hostLevel, _ := factsWallLevel()
		haveRank, _ := admitLevelRank(hostLevel)
		if !valid || haveRank < needRank {
			shownLevel := hostLevel
			if shownLevel == "" {
				shownLevel = api.LevelNone
			}
			e := UserError(api.CodeLevelBelow,
				fmt.Sprintf("this host runs %s sandboxes now, below the requested %s level", shownLevel, minLevel),
				fmt.Sprintf("%s host doctor <host> (or pick a host that supports %s)", brand.Name, minLevel))
			attachFactsData(e, freshFacts())
			return e
		}
	}
	return nil
}

func checkAdmitDrain(opts admitOptions) *proto.Error {
	return checkDrainLocked(true, opts.SkipDrain)
}

// sandboxAdmissionMemory returns the declared memory reservation required for
// m, never counting less than the size the helper will start when Need.Memory
// is smaller or omitted (isolation spec 14.10.3).
func sandboxAdmissionMemory(m *Manifest, need *api.Need) int64 {
	needed := sandboxDeclaredMemory(m)
	if need != nil && need.Memory > 0 {
		needMem := need.Memory
		if isMicroVM(m) {
			needMem = sandbox.MicroVMUnitMemoryMax(needMem)
		}
		if needMem > needed {
			needed = needMem
		}
	}
	return needed
}

func checkNeedRuntimes(digests []string) (missing string, ok bool) {
	for _, raw := range digests {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		hex := strings.TrimPrefix(strings.ToLower(d), "sha256:")
		if !isSHA256Hex(hex) {
			return d, false
		}
		st, err := os.Stat(paths.ArtefactFile(hex))
		if err != nil || !st.Mode().IsRegular() {
			return d, false
		}
	}
	return "", true
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func shortDigestLabel(raw string) string {
	s := strings.TrimSpace(raw)
	hex := strings.TrimPrefix(strings.ToLower(s), "sha256:")
	if len(hex) > 12 {
		return hex[:12]
	}
	return api.CleanText(s, 64)
}

func admitLevelRank(level string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case api.LevelNone:
		return 0, true
	case api.LevelProcess:
		return 1, true
	case api.LevelGVisor:
		return 2, true
	case api.LevelMicroVM:
		return 3, true
	default:
		return -1, false
	}
}

func attachFactsData(e *proto.Error, f api.HostFacts) {
	e.Data, _ = json.Marshal(struct {
		Facts *api.HostFacts `json:"facts"`
	}{Facts: &f})
}

// releaseAdmittedReservation marks an admitted manifest that failed before
// launching as errored so its starting reservation does not hold room for
// startingReservationWindow.
func releaseAdmittedReservation(m *Manifest, cause error) {
	if m == nil {
		return
	}
	cur, err := LoadManifest(m.ID)
	if err != nil {
		cur = m
	}
	if cur.Status.State != StateStarting {
		return
	}
	reason := "failed to start"
	if cause != nil && strings.TrimSpace(cause.Error()) != "" {
		reason = cause.Error()
	}
	cur.Status = Status{State: StateErrored, Since: time.Now().UTC(), Source: "host", Reason: reason}
	_ = cur.Save()
}
