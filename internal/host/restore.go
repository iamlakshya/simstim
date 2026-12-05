package host

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/none"
)

// RestoreResult is one session that restore looked at.
type RestoreResult = api.RestoreResult

// Restore starts again each session that a host restart (or, with all, any
// crash) left without a holder. Each agent resumes its own conversation with
// its resume command, and a session's own command runs again (resumeArgv).
// A turn that was running is not resumed.
func Restore(all bool) []RestoreResult {
	boot := BootID()
	ids, err := listSessionIDs()
	if err != nil {
		return []RestoreResult{{
			Action: "failed",
			Why:    "cannot list sessions: " + err.Error(),
			Hint:   "Check permissions on the host state folder.",
		}}
	}
	sort.Strings(ids)
	childrenByPrimary := map[string][]string{}
	preloaded := make(map[string]*Manifest, len(ids))
	preloadErr := map[string]error{}
	for _, id := range ids {
		m, lerr := LoadManifest(id)
		if lerr != nil {
			if !errors.Is(lerr, os.ErrNotExist) {
				preloadErr[id] = lerr
			}
			continue
		}
		preloaded[id] = m
		if m.SandboxOf != "" {
			childrenByPrimary[m.SandboxOf] = append(childrenByPrimary[m.SandboxOf], id)
		}
	}
	admitIdx := &admitFootprintIndex{}
	var out []RestoreResult
	for _, id := range ids {
		if lerr, bad := preloadErr[id]; bad {
			out = append(out, unreadableRestoreResult(id, lerr))
			continue
		}
		m := preloaded[id]
		if m == nil || m.SandboxOf != "" {
			continue
		}
		if r, ok := restoreOneWith(id, m, boot, all, admitIdx, childrenByPrimary[id], true); ok {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func unreadableRestoreResult(id string, err error) RestoreResult {
	return RestoreResult{
		ID:     id,
		Action: "failed",
		Why:    "cannot read manifest: " + err.Error(),
		Hint:   "Inspect or remove " + homeRel(paths.Manifest(id), "") + " on the host.",
	}
}

// restoreOneWith looks at one session for Restore, under the session's lock.
// It reports false for a session to leave out of the results: one whose
// holder runs, or one whose manifest vanished concurrently.
func restoreOneWith(id string, m *Manifest, boot string, all bool, admitIdx *admitFootprintIndex, knownChildren []string, hasKnownChildren bool) (RestoreResult, bool) {
	if m == nil {
		var err error
		m, err = LoadManifest(id)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return RestoreResult{}, false
			}
			return unreadableRestoreResult(id, err), true
		}
	}
	if m.SandboxOf != "" {
		return RestoreResult{}, false
	}
	r := RestoreResult{ID: id, Name: m.Name}
	unlock, err := lockSession(id)
	if err != nil {
		r.Action, r.Why = "skipped", "a resume, a restore or a delete of it runs"
		return r, true
	}
	defer unlock()
	// Read it again under the lock: a resume may have changed it.
	if m, err = LoadManifest(id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return RestoreResult{}, false
		}
		return unreadableRestoreResult(id, err), true
	}
	switch {
	case alive(id):
		return r, false
	case m.ForkCopyPending:
		r.Action, r.Why = "skipped", "fork copy did not finish"
	case m.HasUnconfirmedStop():
		r.Action, r.Why = "skipped", "previous sandbox stop did not confirm exit"
	case m.Status.State == StateExited || (m.Status.State == StateErrored && !api.IsStatusSequenceSource(m.Status.Source)):
		r.Action, r.Why = "skipped", "the agent had ended"
	case m.Status.State == StateStopped && !all:
		r.Action, r.Why = "skipped", "the session was stopped (use --all or resume)"
	case m.Restart.Policy != "resume":
		r.Action, r.Why = "skipped", "restart policy is "+m.Restart.Policy
	case !all && m.Run.BootID == boot:
		r.Action, r.Why = "skipped", "no restart since it stopped (use --all)"
	case m.Restart.MaxAttempts > 0 && m.Run.RespawnCount >= m.Restart.MaxAttempts:
		r.Action, r.Why = "skipped", fmt.Sprintf("already restored %d times", m.Run.RespawnCount)
	case !all && isMicroVM(m) && m.Status.State != StateWorking && m.Status.State != StateStarting:
		// Lazy restore (spec 6.8, P3.6): a microvm that was not actively working
		// before the host reboot stays stopped until attach or resume wakes it,
		// so idle microvms use no RAM after a reboot.
		m.Run.HolderPID, m.Run.AgentPID, m.Run.Unit = 0, 0, ""
		m.Guest = nil
		m.Status = Status{
			State:  StateStopped,
			Since:  time.Now().UTC(),
			Source: "system",
			Reason: "stopped after host restart (attach to wake)",
		}
		if err := m.Save(); err != nil {
			r.Action, r.Why = "failed", "cannot save stopped session: "+err.Error()
			r.Hint = "Check disk space and permissions on the host state folder."
		} else {
			r.Action, r.Why = "stopped", "lazy restore: wakes on attach"
		}
	default:
		runRestoreStartWith(m, boot, &r, admitIdx, knownChildren, hasKnownChildren)
	}
	return r, true
}

func runRestoreStart(m *Manifest, boot string, r *RestoreResult) {
	runRestoreStartWith(m, boot, r, nil, nil, false)
}

func runRestoreStartWith(m *Manifest, boot string, r *RestoreResult, admitIdx *admitFootprintIndex, knownChildren []string, hasKnownChildren bool) {
	reason := "restored after a host restart"
	if m.Status.State == StateStopped {
		reason = "restored from stopped state"
	}
	m.Run.RespawnCount++
	if len(m.CopyIn) > 0 {
		m.CopiesPending = true
	}
	argv, why, err := startAgain(m, again{
		label:            restoredLabel,
		reason:           reason,
		skipDrain:        true,
		admitIndex:       admitIdx,
		knownChildren:    knownChildren,
		hasKnownChildren: hasKnownChildren,
	})
	r.Argv = argv
	if err != nil {
		var pe *proto.Error
		if errors.As(err, &pe) && pe.Code == api.CodeNoRoom {
			// Admission refused the session at boot: leave it stopped rather
			// than lost so it uses no room and can wake once room frees up
			// (isolation spec 14.10.3).
			if m.Run.RespawnCount > 0 {
				m.Run.RespawnCount--
			}
			m.Run.HolderPID, m.Run.AgentPID, m.Run.Unit = 0, 0, ""
			m.Run.BootID = boot
			m.Guest = nil
			m.Status = Status{
				State:  StateStopped,
				Since:  time.Now().UTC(),
				Source: "system",
				Reason: "stopped after host restart: " + pe.Message,
			}
			if serr := m.Save(); serr != nil {
				r.Action, r.Why = "failed", fmt.Sprintf("admission refused (%s) and could not save stopped session: %v", pe.Message, serr)
				r.Hint = "Check disk space and permissions on the host state folder."
				return
			}
			r.Action, r.Why, r.Hint = "stopped", pe.Message, pe.Hint
			return
		}
		r.Action, r.Why = "failed", err.Error()
		if errors.As(err, &pe) {
			r.Hint = pe.Hint
		}
		return
	}
	r.Action, r.Why = "restored", why
	if mm, merr := LoadManifest(m.ID); merr == nil {
		if fb := MemoryFallbackReason(mm); fb != "" {
			r.Why = why + " (memory could not be restored: " + fb + ")"
		}
	}
}

// again says why a session's agent starts again: restore after a host
// restart, or the user's resume (resume.go).
type again struct {
	// label records when, so that the new holder can tell which:
	// restoredLabel or resumedLabel.
	label string
	// reason starts the reason of the session's state until the agent runs.
	reason string
	// secrets go to the new holder before it starts the agent.
	secrets map[string]api.Secret
	// skipDrain skips the draining check during boot restore (spec 14.10.3).
	skipDrain bool
	// skipWakeChild, when set, names a child session being resumed directly
	// under primary-then-child locks so wakeSandboxChildren skips automatically
	// waking it a second time.
	skipWakeChild string
	// afterAdmit runs after admission and manifest save succeed and before
	// launching the holder or supervisor (for committing staged mirror-home).
	afterAdmit       func() error
	admitIndex       *admitFootprintIndex
	knownChildren    []string
	hasKnownChildren bool
}

func (a again) admitVerb() string {
	if a.label == resumedLabel {
		return "resume"
	}
	return "restore"
}

// startAgain starts the agent of session m again, in a new holder. It runs
// the command from resumeArgv and the session's resume hook, under the cap
// that m asks for. The old holder must be gone. It keeps the session's ID,
// name, folder and worktree. It waits for the start, as New does. It
// returns the command and what it does, such as "continued the latest
// conversation in its folder".
func startAgain(m *Manifest, a again) (argv []string, why string, err error) {
	argv, why, err = resumeArgv(m)
	if err != nil {
		return nil, why, err
	}
	dropUnusableID(m)
	m.Agent.Argv = argv
	m.Agent.LaunchArgv = nil
	now := time.Now().UTC()
	if !isWalled(m) {
		ensureUnwalledWallRecord(m, now)
	}
	m.RunHook = resumeHook(m)
	m.Run.BootID = BootID()
	// The old processes are gone. The new holder or supervisor records its own.
	m.Run.HolderPID, m.Run.AgentPID, m.Run.Unit, m.Run.StopUnconfirmed = 0, 0, "", false
	m.Guest = nil
	m.DebugUntil = nil
	m.Limits = resolveStartAgainLimits(m)
	// To the nanosecond: the holder compares it with the last start, which
	// can be in the same second. The other label goes: after a restore
	// that failed to start the agent, a resume must not look like one.
	delete(m.Labels, restoredLabel)
	delete(m.Labels, resumedLabel)
	delete(m.Labels, MemoryRestoredLabel)
	delete(m.Labels, MemoryFallbackLabel)
	m.Labels = withLabel(m.Labels, a.label, now.Format(time.RFC3339Nano))
	m.Status = Status{State: StateStarting, Since: now, Reason: a.reason + ": " + why}
	var prevManifest *Manifest
	if a.afterAdmit != nil {
		prevManifest, _ = LoadManifest(m.ID)
	}
	admitted, err := admitOrSaveStartAgain(m, a)
	if err != nil {
		return argv, why, err
	}
	if a.afterAdmit != nil {
		if err := a.afterAdmit(); err != nil {
			if prevManifest == nil || prevManifest.Save() != nil {
				releaseAdmittedReservation(m, err)
			}
			a.admitIndex.drop(m.ID)
			return argv, why, err
		}
	}
	if err := startSessionProc(m); err != nil {
		releaseAdmittedReservation(m, err)
		a.admitIndex.drop(m.ID)
		return argv, why, err
	}
	if err := deliverSecrets(m.ID, a.secrets); err != nil {
		if cerr := cleanupFailedRestart(m, admitted, err, a.admitIndex); cerr != nil {
			return argv, why, cerr
		}
		return argv, why, err
	}
	// The holder answers on its socket before it starts the agent, as New
	// knows too: wait for the start before saying it worked.
	if mm := waitStarted(m.ID, waitStartTimeout(m)); mm != nil {
		a.admitIndex.recordManifest(mm, time.Now().UTC())
		if mm.Status.State == StateErrored && mm.Run.AgentPID == 0 {
			return argv, why, erroredStartError(mm, sessionLogPath(mm), 0)
		}
		if WasMemoryRestored(mm) {
			why = "restored from memory snapshot"
		}
	} else {
		a.admitIndex.recordManifest(m, time.Now().UTC())
	}
	if m.SandboxOf == "" && usesSupervisor(m) {
		wakeSandboxChildrenWith(m.ID, a.skipWakeChild, a.knownChildren, a.hasKnownChildren)
	}
	return argv, why, nil
}

func ensureUnwalledWallRecord(m *Manifest, now time.Time) {
	// Sessions started before P6.3 had no Wall record; restoring or
	// resuming them moves them onto the supervisor path via the none driver
	// (isolation spec 21.6).
	if m.Wall == nil {
		m.Wall = &WallRecord{
			Level:   api.LevelNone,
			Driver:  none.DriverName,
			Version: version.Version,
			At:      now,
		}
	} else {
		wCopy := *m.Wall
		wCopy.Level = api.LevelNone
		wCopy.Driver = none.DriverName
		if wCopy.Version == "" {
			wCopy.Version = version.Version
		}
		m.Wall = &wCopy
	}
	m.Env = withHookSocketPath(m.Env, paths.GuestHookSocket(m.ID))
}

func admitOrSaveStartAgain(m *Manifest, a again) (bool, error) {
	if isWalled(m) && m.SandboxOf == "" {
		if err := admitSandboxWith(m, admitOptions{
			Verb:         a.admitVerb(),
			Count:        1,
			SkipDrain:    a.skipDrain,
			StatusReason: m.Status.Reason,
			Footprint:    a.admitIndex,
		}); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, publishUnwalledManifest(m, a.skipDrain, nil)
}

func cleanupFailedRestart(m *Manifest, admitted bool, cause error, admitIdx *admitFootprintIndex) error {
	target := mergeLaunchedRuntime(m)
	if stopErr := stopHolderChecked(m.ID, target); stopErr != nil {
		// Shutdown was not confirmed: preserve runtime identity and admission
		// reservation instead of marking errored and releasing host room.
		return fmt.Errorf("%w (could not confirm shutdown of %s: %w)", cause, m.ID, stopErr)
	}
	admitIdx.drop(m.ID)
	if admitted {
		releaseAdmittedReservation(m, cause)
		return nil
	}
	m.Run.HolderPID, m.Run.AgentPID, m.Run.Unit = 0, 0, ""
	m.Status = Status{State: StateErrored, Since: time.Now().UTC(), Source: "host", Reason: cause.Error()}
	_ = m.Save()
	return nil
}

func mergeLaunchedRuntime(launched *Manifest) *Manifest {
	if launched == nil {
		return nil
	}
	target, err := LoadManifest(launched.ID)
	if err != nil || target == nil {
		return launched
	}
	cp := *target
	if cp.Run.Unit == "" && launched.Run.Unit != "" {
		cp.Run.Unit = launched.Run.Unit
	}
	if cp.Run.HolderPID == 0 && launched.Run.HolderPID > 0 {
		cp.Run.HolderPID = launched.Run.HolderPID
	}
	return &cp
}

// resumeHook is the hook that runs before the agent of m starts again: the
// session's resume hook. When that is the repository's own script, the host
// reads the scripts again first, at the top level of the session's folder
// (spec 19.2). If their setup hash differs from the one that the session
// started with, or the session kept none, the script is skipped, and the
// host's own hook runs, as for a repository that is not trusted. A line in
// the session's log says so.
func resumeHook(m *Manifest) string {
	if isSandboxedWall(m) || isMicroVM(m) {
		return walledResumeHook(m)
	}
	return verifyRepoHook(m, "resume", m.ResumeHook)
}
