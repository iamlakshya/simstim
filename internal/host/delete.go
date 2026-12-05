package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

// Delete stops a session and removes its files, and its worktree when that loses nothing.
func Delete(id string) (DeleteResult, error) {
	var res DeleteResult
	if err := CheckCaller(); err != nil {
		return res, err
	}
	err := deleteSession(id, nil, &res)
	return res, err
}

// DeleteNamed stops and removes session id only while its manifest name is
// still expectedName, returning session_renamed if it changed (cli-spec 9.5).
func DeleteNamed(id, expectedName string) (DeleteResult, error) {
	var res DeleteResult
	if err := CheckCaller(); err != nil {
		return res, err
	}
	err := deleteSession(id, &expectedName, &res)
	return res, err
}

// DeleteResult says what deleting a session did.
type DeleteResult = api.DeleteResult

func deleteSession(id string, expectedName *string, res *DeleteResult) error {
	if !validID(id) {
		return UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	if _, err := os.Stat(paths.SessionDir(id)); err != nil {
		return UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	unlock, err := lockSession(id)
	if err != nil {
		return err
	}
	// The folder goes, with the lock's file in it, while the lock holds.
	defer unlock()
	return deleteSessionLocked(id, expectedName, res)
}

func deleteSessionLocked(id string, expectedName *string, res *DeleteResult) error {
	m, loadErr := LoadManifest(id)
	if expectedName != nil {
		if loadErr != nil {
			if errors.Is(loadErr, os.ErrNotExist) {
				return UserError("not_found", "no session "+id, "List sessions to find its ID.")
			}
			return UserError("session_renamed", "cannot read session "+id+"'s name, so it was not deleted", "List sessions to check its name, then delete it again.")
		}
		if m.Name != *expectedName {
			return UserError("session_renamed", fmt.Sprintf("session %s is now named %q, not %q, so it was not deleted", id, m.Name, *expectedName),
				"List sessions to check its name, then delete it again.")
		}
	}
	if err := stopHolderChecked(id, m); err != nil {
		return err
	}
	_, _, err := removeStoppedSessionFilesLocked(id, m, false, nil, res)
	return err
}

// cleanupFailedSecretsStartLocked tears down a session whose initial secret
// delivery failed before the agent started. It merges any just-launched unit or
// holder PID from launched onto the on-disk manifest so real launched processes
// are stopped cleanly. When stopping a real unit or holder PID fails (or on any
// walled session), the session directory is preserved for recovery.
func cleanupFailedSecretsStartLocked(id string, launched *Manifest) {
	target, err := LoadManifest(id)
	if err != nil || target == nil {
		target = launched
	} else if launched != nil {
		cp := *target
		if cp.Run.Unit == "" && launched.Run.Unit != "" {
			cp.Run.Unit = launched.Run.Unit
		}
		if cp.Run.HolderPID == 0 && launched.Run.HolderPID > 0 {
			cp.Run.HolderPID = launched.Run.HolderPID
		}
		target = &cp
	}
	if err := stopHolderChecked(id, target); err != nil {
		hasLaunchedProc := target != nil && (target.Run.Unit != "" || target.Run.HolderPID > 0)
		if hasLaunchedProc || (target != nil && isWalled(target)) {
			return
		}
	}
	_, _, _ = removeStoppedSessionFilesLocked(id, target, false, nil, &DeleteResult{})
}

func worktreeKeepReason(name, msg string, kept *proto.Error) string {
	if kept != nil && strings.TrimSpace(kept.Message) != "" {
		return kept.Message
	}
	if strings.TrimSpace(msg) != "" {
		return msg
	}
	return fmt.Sprintf("kept session %s: worktree has unsaved changes", name)
}

func keepOrError(keep bool, reason string, err error) (bool, string, error) {
	if keep {
		return false, reason, nil
	}
	return false, "", err
}

// removeStoppedSessionFilesLocked performs post-stop session teardown under
// op.lock, shared between Delete and detached throwaway exit paths. When
// keepOnWorktreeRefusal is true (automatic --rm exit), any refusal from
// removeWorktree, launcher slot destruction, child cleanup, or directory
// removal keeps the session intact and returns (false, keepReason, nil).
func removeStoppedSessionFilesLocked(id string, m *Manifest, keepOnWorktreeRefusal bool, beforeRemove func(), res *DeleteResult) (removed bool, keepReason string, err error) {
	name := id
	if m != nil && m.Name != "" {
		name = m.Name
	}
	if keepOnWorktreeRefusal && m != nil && m.SandboxOf == "" && m.Git != nil {
		if msg, kept := removeWorktree(m.Git); kept != nil || worktreeMsgKept(msg) {
			return false, worktreeKeepReason(name, msg, kept), nil
		}
	}
	if derr := destroyOwnAccountSession(id, m); derr != nil {
		return keepOrError(keepOnWorktreeRefusal, fmt.Sprintf("kept session %s: could not destroy launcher slot (%v)", name, derr), derr)
	}
	if m != nil && m.SandboxOf == "" {
		if keptReason, cerr := removePrimaryDependentsLocked(id, m, keepOnWorktreeRefusal, res); cerr != nil {
			return keepOrError(keepOnWorktreeRefusal, keptReason, cerr)
		}
	}
	if beforeRemove != nil {
		beforeRemove()
	}
	if rerr := removeSessionDir(paths.SessionDir(id)); rerr != nil {
		return keepOrError(keepOnWorktreeRefusal, fmt.Sprintf("kept session %s: could not remove session files (%v)", name, rerr), fmt.Errorf("remove the files of session %s: %w", id, rerr))
	}
	recentFoldersGen.Add(1)
	if m != nil && m.SandboxOf == "" && usesSupervisor(m) {
		cleanWalledRuntimeFiles(id)
	}
	RemoveResourceStats(id)
	recordSessionRemoved(id, m)
	if res != nil {
		res.Deleted = true
	}
	return true, "", nil
}

func removePrimaryDependentsLocked(id string, m *Manifest, keepOnWorktreeRefusal bool, res *DeleteResult) (string, error) {
	childInfos, cerr := deleteSandboxChildren(id)
	if res != nil {
		res.Sessions = append([]SessionInfo{infoFrom(m, false)}, childInfos...)
	}
	if cerr != nil {
		name := m.Name
		if name == "" {
			name = id
		}
		return fmt.Sprintf("kept session %s: could not remove child sessions (%v)", name, cerr), cerr
	}
	if !keepOnWorktreeRefusal && res != nil {
		var kept *proto.Error
		if res.Worktree, kept = removeWorktree(m.Git); kept != nil {
			res.WorktreeCode, res.WorktreeHint = kept.Code, kept.Hint
		}
	}
	return "", nil
}

func cleanWalledRuntimeFiles(id string) {
	_ = os.RemoveAll(paths.GuestRuntimeDir(id))
	_ = os.RemoveAll(paths.PortDir(id))
	_ = os.Remove(paths.VMMSocket(id))
	_ = os.Remove(paths.VsockSocket(id))
	_ = os.Remove(paths.VMMSocketDir(id))
}

// launcherDestroyFn tears down root-owned OwnAccount slots. Tests may replace it.
var launcherDestroyFn = LauncherDestroy

func destroyOwnAccountSession(id string, m *Manifest) error {
	if m == nil || m.Wall == nil || !m.Wall.OwnAccount {
		return nil
	}
	dctx, dcancel := context.WithTimeout(context.Background(), 15*time.Second)
	derr := launcherDestroyFn(dctx, id)
	dcancel()
	if derr != nil && !launcherSlotConfirmedAbsent(derr, id) {
		return derr
	}
	return nil
}

func launcherSlotConfirmedAbsent(err error, id string) bool {
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != api.CodeLauncherRefused {
		return false
	}
	if !strings.HasSuffix(pe.Message, fmt.Sprintf(": session %s not found", id)) {
		return false
	}
	_, statErr := os.Lstat(filepath.Join(slotVMsDirFunc(), id))
	return errors.Is(statErr, os.ErrNotExist)
}

func recordSessionRemoved(id string, m *Manifest) {
	var name, agent string
	if m != nil {
		name, agent = m.Name, m.Agent.Kind
	}
	RecordWatchEvent(api.WatchEvent{
		Event:   api.EventSessionRemoved,
		Session: id,
		Name:    name,
		Agent:   agent,
	})
}

// deleteSandboxChildren removes all child session directories belonging to
// primaryID (after the primary supervisor has already been stopped) while
// acquiring each child's operation lock in primary-then-child order, and
// returns the SessionInfo summaries of deleted children along with any error.
func deleteSandboxChildren(primaryID string) ([]SessionInfo, error) {
	children, err := sandboxChildren(primaryID)
	if err != nil {
		return nil, err
	}
	out := make([]SessionInfo, 0, len(children))
	var errs []error
	for _, c := range children {
		var removed *Manifest
		ok, lerr := withSandboxChildLock(primaryID, c.ID, func(fresh *Manifest) error {
			_ = os.Remove(paths.Socket(fresh.ID))
			if rerr := removeSessionDir(paths.SessionDir(fresh.ID)); rerr != nil {
				return fmt.Errorf("remove child session %s: %w", fresh.ID, rerr)
			}
			recentFoldersGen.Add(1)
			removed = fresh
			return nil
		})
		if lerr != nil {
			errs = append(errs, lerr)
			continue
		}
		if !ok || removed == nil {
			continue
		}
		out = append(out, infoFrom(removed, false))
		recordSessionRemoved(removed.ID, removed)
	}
	return out, errors.Join(errs...)
}
