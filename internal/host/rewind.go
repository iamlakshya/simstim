package host

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

// Rewind restores one microvm session to a stored disk checkpoint following
// isolation spec 21.2 steps 1–6:
//  1. Resolve the chosen checkpoint before stopping or cloning.
//  2. Stop the sandbox cleanly.
//  3. Reflink the current disk as a new pre-rewind checkpoint (no prune yet).
//  4. Reflink the chosen checkpoint over disk.img atomically, then prune.
//  5. Restore each session's agent_session_id from the checkpoint sidecar
//     (leaving Manifest.Pulled untouched) and cold-start with the resume command.
//  6. Record a trusted "rewind" entry in audit.jsonl.
func Rewind(a api.RewindArgs) (api.RewindResult, error) {
	if !validID(a.ID) {
		return api.RewindResult{}, UserError("not_found", "no session "+a.ID, "List sessions to find its ID.")
	}
	if err := CheckCaller(); err != nil {
		return api.RewindResult{}, err
	}
	if err := checkDrain(false); err != nil {
		return api.RewindResult{}, err
	}
	unlock, err := lockSession(a.ID)
	if err != nil {
		return api.RewindResult{}, err
	}
	defer unlock()

	m, keep, secrets, target, targetDisk, err := prepareRewindLocked(a)
	if err != nil {
		return api.RewindResult{}, err
	}
	ownAccount := m.Wall != nil && m.Wall.OwnAccount

	// Capture live branch heads before stopping the sandbox (best-effort).
	preRefs := currentRefsForSession(m)

	// Step 2: stop the sandbox cleanly (even when the socket already closed but
	// a systemd unit or holder PID may still be tearing down).
	if alive(m.ID) || m.Run.Unit != "" || m.Run.HolderPID > 0 || m.HasUnconfirmedStop() {
		if _, err := checkpointStopHolder(m.ID, m); err != nil {
			return api.RewindResult{}, err
		}
		if reloaded, rerr := LoadManifest(m.ID); rerr == nil {
			m = reloaded
		}
	}

	// Step 3: save the current disk as a new pre-rewind checkpoint so
	// `rewind <session> 1` undoes the rewind. Do NOT prune until step 4 ends.
	preName, err := savePreRewindCheckpoint(m, preRefs)
	if err != nil {
		return api.RewindResult{}, UserError("rewind_failed", "save pre-rewind checkpoint: "+err.Error(), "Check free disk space and try again.")
	}

	// Step 4: reflink target checkpoint over disk.img atomically.
	if err := restoreCheckpointDisk(m, target.Name, targetDisk); err != nil {
		return api.RewindResult{}, UserError("rewind_failed", "restore checkpoint disk: "+err.Error(), "Check free disk space and try again.")
	}
	if perr := PruneSessionCheckpoints(m.ID, keep, preName, ownAccount); perr != nil {
		warnSession(m.ID, "could not prune old checkpoints after rewind", "err", perr)
	}

	// Step 5: restore agent_session_id in trusted manifest(s) without touching
	// Manifest.Pulled, then cold-start with the agent's resume command.
	applyCheckpointAgentState(m, target)
	if err := m.Save(); err != nil {
		return api.RewindResult{}, UserError("rewind_failed", "save restored manifest: "+err.Error(), "Check disk space and try again.")
	}
	if err := restoreChildAgentStates(m.ID, target); err != nil {
		return api.RewindResult{}, UserError("rewind_failed", "save restored child manifest: "+err.Error(), "Check disk space and permissions on the host.")
	}

	_, _, err = checkpointStartAgain(m, again{label: resumedLabel, reason: "started by rewind", secrets: secrets})
	var refused *proto.Error
	switch {
	case errors.As(err, &refused) && (refused.Code == dangerRefused || refused.Code == "digest_mismatch" || isAdmissionRefusal(refused.Code)):
		return api.RewindResult{}, refused
	case err != nil:
		return api.RewindResult{}, startFailedError(err)
	}
	if mm := waitStarted(m.ID, time.Second); mm != nil {
		m = mm
	}

	// Step 6: write trusted rewind audit entry.
	AppendAuditEntry(m.ID, "rewind", m.Wall.Level, m.Wall.Driver, fmt.Sprintf("target=%s pre_rewind=%s", target.Name, preName))
	return api.RewindResult{
		ID:         m.ID,
		Checkpoint: target.Name,
		PreRewind:  preName,
		Session:    infoFrom(m, alive(m.ID)),
	}, nil
}

func prepareRewindLocked(a api.RewindArgs) (m *Manifest, keep int, secrets map[string]api.Secret, target CheckpointRecord, targetDisk string, err error) {
	m, err = LoadManifest(a.ID)
	if err != nil {
		return nil, 0, nil, CheckpointRecord{}, "", UserError("not_found", "no session "+a.ID, "List sessions to find its ID.")
	}
	if m.ForkCopyPending {
		return nil, 0, nil, CheckpointRecord{}, "", forkCopyIncompleteError(m)
	}
	keep, err = checkCheckpointEligible(m)
	if err != nil {
		return nil, 0, nil, CheckpointRecord{}, "", err
	}
	// Check host drain before stopping the live sandbox or mutating disk and
	// checkpoints (Agy #4).
	if isWalled(m) {
		if err := checkDrain(true); err != nil {
			return nil, 0, nil, CheckpointRecord{}, "", err
		}
	}
	secrets, err = resumeSecrets(m.Secrets, a.Secrets)
	if err != nil {
		return nil, 0, nil, CheckpointRecord{}, "", err
	}
	recs, err := LoadCheckpoints(m.ID)
	if err != nil {
		return nil, 0, nil, CheckpointRecord{}, "", UserError("rewind_failed", "cannot read checkpoints: "+err.Error(), "Check the session folder permissions.")
	}
	target, err = resolveCheckpointTarget(m, recs, a.Name, a.Index)
	if err != nil {
		return nil, 0, nil, CheckpointRecord{}, "", err
	}
	ownAccount := m.Wall != nil && m.Wall.OwnAccount
	targetDisk = CheckpointDiskPath(m.ID, target.Name)
	if !ownAccount {
		if _, err := os.Stat(targetDisk); err != nil {
			return nil, 0, nil, CheckpointRecord{}, "", UserError("rewind_unknown",
				fmt.Sprintf("%s checkpoint %s is missing on disk", m.Name, target.Name),
				rewindListHint(m))
		}
	}
	// Pre-check resumeArgv against the target checkpoint's agent state before
	// stopping the live sandbox or mutating disk.img. Copy only Agent fields
	// so m.Guest and m.Wall pointers stay untouched before preRefs capture.
	checkM := *m
	if st, ok := target.AgentSessions[m.ID]; ok {
		checkM.Agent.AgentSessionID = st.AgentSessionID
		checkM.Agent.IDSource = st.IDSource
	}
	if _, _, err := resumeArgv(&checkM); err != nil {
		return nil, 0, nil, CheckpointRecord{}, "", err
	}
	return m, keep, secrets, target, targetDisk, nil
}

func resolveCheckpointTarget(m *Manifest, recs []CheckpointRecord, name string, index int) (CheckpointRecord, error) {
	if name != "" {
		if !api.ValidCheckpointName(name) {
			return CheckpointRecord{}, UserError("rewind_unknown",
				fmt.Sprintf("%s has no checkpoint %s: it keeps %d", m.Name, name, len(recs)),
				rewindListHint(m))
		}
		for _, r := range recs {
			if r.Name == name {
				return r, nil
			}
		}
		return CheckpointRecord{}, UserError("rewind_unknown",
			fmt.Sprintf("%s has no checkpoint %s: it keeps %d", m.Name, name, len(recs)),
			rewindListHint(m))
	}
	if index < 1 || index > len(recs) {
		return CheckpointRecord{}, UserError("rewind_unknown",
			fmt.Sprintf("%s has no checkpoint %d: it keeps %d", m.Name, index, len(recs)),
			rewindListHint(m))
	}
	return recs[index-1], nil
}

func validHintHostName(s string) bool {
	if s == "" || s[0] == '-' || len(s) > 120 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func rewindListHint(m *Manifest) string {
	target := m.ID
	if validHintHostName(m.HostName) {
		target = m.HostName + "/" + m.ID
	}
	return fmt.Sprintf("%s rewind %s --list", brand.Name, api.ShellQuote(target))
}

func savePreRewindCheckpoint(m *Manifest, refs map[string]string) (string, error) {
	cpDir := paths.CheckpointsDir(m.ID)
	if err := paths.EnsurePrivateDir(cpDir); err != nil {
		return "", err
	}
	preName, preTime := NextCheckpointName(m.ID, checkpointClock())
	ownAccount := m.Wall != nil && m.Wall.OwnAccount
	var finalDisk string
	if ownAccount {
		cctx, ccancel := context.WithTimeout(context.Background(), 2*time.Minute)
		err := LauncherCopy(cctx, m.ID, m.ID+"/checkpoints/"+preName)
		ccancel()
		if err != nil {
			return "", err
		}
		finalDisk = SlotCheckpointDiskPath(m.ID, preName)
	} else {
		diskPath := paths.SessionDisk(m.ID)
		if _, err := os.Stat(diskPath); err != nil {
			return "", fmt.Errorf("session disk missing: %w", err)
		}
		tmpDisk := filepath.Join(cpDir, ".tmp-"+preName+".disk")
		cloned, err := checkpointCloneFile(tmpDisk, diskPath)
		if err != nil {
			return "", err
		}
		if !cloned {
			return "", errors.New("filesystem refused FICLONE reflink")
		}
		finalDisk = CheckpointDiskPath(m.ID, preName)
		if err := os.Rename(tmpDisk, finalDisk); err != nil {
			_ = os.Remove(tmpDisk)
			return "", fmt.Errorf("commit pre-rewind disk: %w", err)
		}
	}
	agentStates, err := snapshotSandboxAgentStates(m)
	if err != nil {
		if finalDisk != "" {
			_ = os.Remove(finalDisk)
		}
		return "", err
	}
	rec := CheckpointRecord{
		Name:          preName,
		CreatedAt:     preTime,
		Refs:          maps.Clone(refs),
		AgentSessions: agentStates,
	}
	if err := WriteCheckpointRecord(CheckpointJSONPath(m.ID, preName), rec); err != nil {
		if finalDisk != "" {
			_ = os.Remove(finalDisk)
		}
		return "", err
	}
	return preName, nil
}

func restoreCheckpointDisk(m *Manifest, targetName, targetDisk string) error {
	if m.Wall != nil && m.Wall.OwnAccount {
		cctx, ccancel := context.WithTimeout(context.Background(), 2*time.Minute)
		err := LauncherCopy(cctx, m.ID+"/checkpoints/"+targetName, m.ID)
		ccancel()
		if err != nil {
			return err
		}
		_ = RemoveMemorySnapshot(m.ID)
		return nil
	}
	sessDir := paths.SessionDir(m.ID)
	tmpDisk := filepath.Join(sessDir, fmt.Sprintf(".disk.img.rewind-%d", checkpointClock().UnixNano()))
	cloned, err := checkpointCloneFile(tmpDisk, targetDisk)
	if err != nil {
		return err
	}
	if !cloned {
		return errors.New("filesystem refused FICLONE reflink")
	}
	if err := os.Rename(tmpDisk, paths.SessionDisk(m.ID)); err != nil {
		_ = os.Remove(tmpDisk)
		return fmt.Errorf("replace session disk: %w", err)
	}
	_ = RemoveMemorySnapshot(m.ID)
	return nil
}

func snapshotSandboxAgentStates(primary *Manifest) (map[string]CheckpointAgentState, error) {
	out := map[string]CheckpointAgentState{
		primary.ID: {
			AgentSessionID: primary.Agent.AgentSessionID,
			IDSource:       primary.Agent.IDSource,
		},
	}
	children, err := sandboxChildren(primary.ID)
	if err != nil {
		return nil, fmt.Errorf("list child sessions for checkpoint: %w", err)
	}
	for _, ch := range children {
		out[ch.ID] = CheckpointAgentState{
			AgentSessionID: ch.Agent.AgentSessionID,
			IDSource:       ch.Agent.IDSource,
		}
	}
	return out, nil
}

func applyCheckpointAgentState(m *Manifest, target CheckpointRecord) {
	if st, ok := target.AgentSessions[m.ID]; ok {
		m.Agent.AgentSessionID = st.AgentSessionID
		m.Agent.IDSource = st.IDSource
	}
	m.LastRefs = maps.Clone(target.Refs)
	if m.Guest == nil && len(target.Refs) > 0 {
		m.Guest = &GuestClaims{}
	}
	if m.Guest != nil {
		m.Guest.Refs = maps.Clone(target.Refs)
	}
	if m.Wall != nil {
		m.Wall.CheckpointsPaused = ""
		m.Wall.MemoryKept = false
	}
	m.Run.RespawnCount = 0
}

func restoreChildAgentStates(primaryID string, target CheckpointRecord) error {
	if len(target.AgentSessions) == 0 {
		return nil
	}
	children, err := sandboxChildren(primaryID)
	if err != nil {
		return fmt.Errorf("list child sessions for rewind: %w", err)
	}
	for _, cm := range children {
		st, ok := target.AgentSessions[cm.ID]
		if !ok {
			continue
		}
		unlock, err := lockSessionWait(cm.ID, 5*time.Second)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || isProtoErrorCode(err, "not_found") {
				continue
			}
			return fmt.Errorf("lock child session %s: %w", cm.ID, err)
		}
		fresh, lerr := LoadManifest(cm.ID)
		if lerr != nil {
			unlock()
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("reload child session %s: %w", cm.ID, lerr)
		}
		if fresh.SandboxOf != primaryID {
			unlock()
			continue
		}
		fresh.Agent.AgentSessionID = st.AgentSessionID
		fresh.Agent.IDSource = st.IDSource
		serr := fresh.Save()
		unlock()
		if serr != nil {
			return fmt.Errorf("save child session %s: %w", cm.ID, serr)
		}
	}
	return nil
}
