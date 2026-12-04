package host

import (
	"errors"
	"fmt"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
)

// UnconfirmedStopError returns the refusal error when a session's previous
// sandbox teardown did not confirm exit on the current host boot.
func UnconfirmedStopError(m *Manifest, op string) *proto.Error {
	name := ""
	if m != nil {
		name = m.Name
		if name == "" {
			name = m.ID
		}
	}
	return UserError("stop_failed",
		fmt.Sprintf("session %s did not confirm its last sandbox stop; refusing to %s while the previous sandbox may still be running", name, op),
		"Run stop or inspect running sandbox processes on the host before retrying.")
}

const keepMemoryRequestTimeout = 90 * time.Second

// keepMemoryStopWait is the minimum wait for a microVM supervisor to finish
// writing its memory snapshot and close its socket after acking OpStop.
var keepMemoryStopWait = 15 * time.Second

func stopSandboxKeepMemory(requestedID, primaryID string, primary *Manifest, children []*Manifest) (*StopResult, error) {
	if !isMicroVM(primary) {
		level := "none"
		if primary != nil && primary.Wall != nil && primary.Wall.Level != "" {
			level = primary.Wall.Level
		}
		return nil, UserError("keep_memory_wall",
			fmt.Sprintf("keeping memory on stop needs a microvm sandbox, and %s uses %s", primary.Name, level),
			"Run "+brand.Name+" stop without --keep-memory, or start the session with --wall microvm.")
	}
	running := alive(primaryID)
	if !running && primary.Status.State == StateStopped {
		if primary.Wall != nil && primary.Wall.MemoryKept && HasMemorySnapshot(primaryID) {
			if primary.Run.Unit != "" {
				if err := stopUnitChecked(primary.Run.Unit); err != nil {
					return nil, err
				}
				primary.Run.Unit = ""
				if err := primary.Save(); err != nil {
					return nil, fmt.Errorf("save the manifest of session %s: %w", primary.ID, err)
				}
			}
			reconciled, rerr := reconcileStoppedChildren(primaryID, children, true, "stopped with memory kept")
			if rerr != nil {
				return nil, rerr
			}
			all, reqInfo := collectSandboxStopSessions(requestedID, primary, children)
			return &StopResult{
				Session:        reqInfo,
				AlreadyStopped: !reconciled,
				MemoryKept:     true,
				Sessions:       all,
			}, nil
		}
		return nil, UserError("not_running",
			primary.Name+" is already stopped without saved memory",
			"Resume it first, then run "+brand.Name+" stop --keep-memory.")
	}
	if !running {
		return nil, UserError("not_running",
			primary.Name+" is not running, so its memory cannot be saved",
			"Resume it first, then run "+brand.Name+" stop --keep-memory.")
	}

	if err := stopWalledHolderKeepMemory(primaryID, primary); err != nil {
		return nil, err
	}
	all, reqInfo, err := finalizeStoppedSandbox(requestedID, primaryID, primary, children, true, "stopped with memory kept")
	if err != nil {
		return nil, err
	}
	return &StopResult{Session: reqInfo, MemoryKept: true, Sessions: all}, nil
}

func markManifestStopped(sm *Manifest, now time.Time, keepMemory bool, reason string) error {
	sm.Run.HolderPID = 0
	sm.Run.AgentPID = 0
	sm.Run.Unit = ""
	sm.Run.RespawnCount = 0
	sm.Run.StopUnconfirmed = false
	sm.Guest = nil
	sm.DebugUntil = nil
	if sm.Wall != nil {
		sm.Wall.MemoryKept = keepMemory
	}
	sm.Status = Status{
		State:  StateStopped,
		Since:  now,
		Source: "user",
		Reason: reason,
	}
	return sm.Save()
}

func childNeedsStopReconcile(c *Manifest, keepMemory bool) bool {
	if c == nil {
		return false
	}
	if c.Status.State != StateStopped ||
		c.Run.HolderPID != 0 ||
		c.Run.AgentPID != 0 ||
		c.Run.Unit != "" ||
		c.Run.RespawnCount != 0 ||
		c.Run.StopUnconfirmed ||
		c.Guest != nil ||
		c.DebugUntil != nil {
		return true
	}
	return c.Wall != nil && c.Wall.MemoryKept != keepMemory
}

func reconcileStoppedChildren(primaryID string, children []*Manifest, keepMemory bool, reason string) (bool, error) {
	now := time.Now().UTC()
	var updated bool
	var childErrs []error
	for i, c := range children {
		if !childNeedsStopReconcile(c, keepMemory) {
			continue
		}
		ok, lerr := withSandboxChildLock(primaryID, c.ID, func(fresh *Manifest) error {
			if !childNeedsStopReconcile(fresh, keepMemory) {
				children[i] = fresh
				return nil
			}
			if serr := markManifestStopped(fresh, now, keepMemory, reason); serr != nil {
				return fmt.Errorf("save the manifest of child session %s: %w", fresh.ID, serr)
			}
			children[i] = fresh
			updated = true
			return nil
		})
		if lerr != nil {
			childErrs = append(childErrs, lerr)
			continue
		}
		if !ok {
			children[i] = nil
		}
	}
	if len(childErrs) > 0 {
		return false, errors.Join(childErrs...)
	}
	return updated, nil
}

func anyChildHasKeptMemory(children []*Manifest) bool {
	for _, c := range children {
		if c != nil && c.Wall != nil && c.Wall.MemoryKept {
			return true
		}
	}
	return false
}

func finalizeStoppedSandbox(
	requestedID, primaryID string,
	primary *Manifest,
	children []*Manifest,
	keepMemory bool,
	reason string,
) (all []SessionInfo, reqInfo SessionInfo, err error) {
	if reloaded, rerr := LoadManifest(primaryID); rerr == nil {
		primary = reloaded
	}
	now := time.Now().UTC()
	if err := markManifestStopped(primary, now, keepMemory, reason); err != nil {
		return nil, SessionInfo{}, fmt.Errorf("save the manifest of session %s: %w", primary.ID, err)
	}
	all = make([]SessionInfo, 0, 1+len(children))
	pInfo := infoFrom(primary, false)
	all = append(all, pInfo)
	reqInfo = pInfo
	var childErrs []error
	for _, c := range children {
		var saved *Manifest
		ok, lerr := withSandboxChildLock(primaryID, c.ID, func(fresh *Manifest) error {
			if serr := markManifestStopped(fresh, now, keepMemory, reason); serr != nil {
				return fmt.Errorf("save the manifest of child session %s: %w", fresh.ID, serr)
			}
			saved = fresh
			return nil
		})
		if lerr != nil {
			childErrs = append(childErrs, lerr)
			continue
		}
		if !ok || saved == nil {
			continue
		}
		ci := infoFrom(saved, false)
		all = append(all, ci)
		if saved.ID == requestedID {
			reqInfo = ci
		}
	}
	if len(childErrs) > 0 {
		return nil, SessionInfo{}, errors.Join(childErrs...)
	}
	return all, reqInfo, nil
}

func stopWalledHolderKeepMemory(id string, m *Manifest) error {
	if _, err := HolderRequest(id, api.OpStop, api.StopArgs{ID: id, KeepMemory: true}, keepMemoryRequestTimeout); err != nil {
		return err
	}
	waitMax := stopWait
	if waitMax < keepMemoryStopWait {
		waitMax = keepMemoryStopWait
	}
	deadline := time.Now().Add(waitMax)
	for alive(id) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if err := stopHolderUnitOrPID(id, m, true); err != nil {
		return err
	}
	cleanStoppedHolderRuntime(id)
	return nil
}

func discardSavedMemoryIfPresent(primaryID string, primary *Manifest, children []*Manifest) (bool, error) {
	primaryHad := primary != nil && primary.Wall != nil && primary.Wall.MemoryKept
	snapHad := HasMemorySnapshot(primaryID)
	if !primaryHad && !snapHad && !anyChildHasKeptMemory(children) {
		return false, nil
	}
	if err := RemoveMemorySnapshot(primaryID); err != nil {
		return false, fmt.Errorf("remove saved memory snapshot for session %s: %w", primaryID, err)
	}
	now := time.Now().UTC()
	if primary != nil && (primaryHad || snapHad) {
		if primary.Wall != nil {
			primary.Wall.MemoryKept = false
		}
		primary.Status.Reason = "stopped by request"
		primary.Status.Since = now
		if err := primary.Save(); err != nil {
			return false, fmt.Errorf("save manifest of session %s after discarding memory: %w", primary.ID, err)
		}
	}
	var childErrs []error
	for i, c := range children {
		if c == nil || c.Wall == nil || !c.Wall.MemoryKept {
			continue
		}
		ok, lerr := withSandboxChildLock(primaryID, c.ID, func(fresh *Manifest) error {
			if fresh.Wall != nil {
				fresh.Wall.MemoryKept = false
			}
			if fresh.Status.State == StateStopped {
				fresh.Status.Reason = "stopped by request"
				fresh.Status.Since = now
			}
			if err := fresh.Save(); err != nil {
				return fmt.Errorf("save manifest of child session %s after discarding memory: %w", fresh.ID, err)
			}
			children[i] = fresh
			return nil
		})
		if lerr != nil {
			childErrs = append(childErrs, lerr)
			continue
		}
		if !ok {
			children[i] = nil
		}
	}
	if len(childErrs) > 0 {
		return false, errors.Join(childErrs...)
	}
	return true, nil
}

func collectSandboxStopSessions(requestedID string, primary *Manifest, children []*Manifest) (all []SessionInfo, reqInfo SessionInfo) {
	all = make([]SessionInfo, 0, 1+len(children))
	pInfo := infoFrom(primary, false)
	all = append(all, pInfo)
	reqInfo = pInfo
	for _, c := range children {
		if c == nil {
			continue
		}
		ci := infoFrom(c, alive(c.ID))
		all = append(all, ci)
		if c.ID == requestedID {
			reqInfo = ci
		}
	}
	return all, reqInfo
}

func checkResumeMemorySnapshotSize(m *Manifest, a api.ResumeArgs) error {
	if m == nil || m.Wall == nil || !m.Wall.MemoryKept || !HasMemorySnapshot(m.ID) {
		return nil
	}
	if a.MemoryMax == 0 && a.CPUs == 0 {
		return nil
	}
	meta, ok := tryLoadMemorySnapshotMeta(m.ID)
	if !ok {
		return nil
	}
	memAsked := m.Limits.MemoryAsked
	switch {
	case a.MemoryMax > 0:
		memAsked = a.MemoryMax
	case a.MemoryMax < 0:
		memAsked = 0
	}
	cpusAsked := m.Limits.CPUsAsked
	switch {
	case a.CPUs > 0:
		cpusAsked = a.CPUs
	case a.CPUs < 0:
		cpusAsked = 0
	}
	resolved := resolveSessionLimitsForWall(memAsked, cpusAsked, m.Limits.DiskMax, m.Agent.Kind, isWalled(m), isMicroVM(m), isNitro(m))
	memChanged := a.MemoryMax != 0 && meta.MemoryBytes > 0 && resolved.MemoryMax != meta.MemoryBytes
	cpuChanged := a.CPUs != 0 && meta.CPUs > 0 && resolved.CPUs != meta.CPUs
	if !memChanged && !cpuChanged {
		return nil
	}
	target := "<host>/" + m.ID
	if m.HostName != "" {
		target = shellQuote(m.HostName + "/" + m.ID)
	}
	return UserError("memory_snapshot_size",
		fmt.Sprintf("cannot change CPUs or memory while %s has saved memory (%s, %d CPUs)",
			m.Name, formatSnapshotMemBytes(meta.MemoryBytes), meta.CPUs),
		fmt.Sprintf("Run %s stop %s to discard saved memory, then resume with the new size.", brand.Name, target))
}

func tryLoadMemorySnapshotMeta(id string) (MemorySnapshotMeta, bool) {
	meta, err := LoadMemorySnapshotMeta(id)
	if err != nil {
		return MemorySnapshotMeta{}, false
	}
	return meta, true
}

func formatSnapshotMemBytes(n int64) string {
	switch {
	case n >= 1<<30 && n%(1<<30) == 0:
		return fmt.Sprintf("%dG", n>>30)
	case n >= 1<<30:
		return fmt.Sprintf("%.1fG", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%dM", n>>20)
	default:
		return fmt.Sprintf("%dB", n)
	}
}
