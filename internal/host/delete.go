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
	if err := destroyOwnAccountSession(id, m); err != nil {
		return err
	}
	if m != nil && m.SandboxOf == "" {
		childInfos, cerr := deleteSandboxChildren(id)
		res.Sessions = append([]SessionInfo{infoFrom(m, false)}, childInfos...)
		if cerr != nil {
			return cerr
		}
		var kept *proto.Error
		if res.Worktree, kept = removeWorktree(m.Git); kept != nil {
			res.WorktreeCode, res.WorktreeHint = kept.Code, kept.Hint
		}
	}
	if err := removeSessionDir(paths.SessionDir(id)); err != nil {
		return fmt.Errorf("remove the files of session %s: %w", id, err)
	}
	if m != nil && m.SandboxOf == "" && usesSupervisor(m) {
		cleanWalledRuntimeFiles(id)
	}
	recordSessionRemoved(id, m)
	res.Deleted = true
	return nil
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
