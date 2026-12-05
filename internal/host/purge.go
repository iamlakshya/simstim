package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

// disableLingerFn disables systemd linger for a user during purge. Tests may
// replace it.
var disableLingerFn = disableLingerReal

func disableLingerReal(username string) error {
	if username == "" || !lingerOn() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "loginctl", "disable-linger", username).CombinedOutput()
	if err != nil {
		out2, err2 := exec.CommandContext(ctx, "sudo", "-n", "loginctl", "disable-linger", username).CombinedOutput()
		if err2 != nil {
			msg := strings.TrimSpace(string(out))
			if s2 := strings.TrimSpace(string(out2)); s2 != "" {
				msg = s2
			}
			return fmt.Errorf("could not turn linger off for %s (%s); run: sudo loginctl disable-linger %s", username, msg, username)
		}
	}
	if lingerOn() {
		return fmt.Errorf("linger stayed on for %s; run: sudo loginctl disable-linger %s", username, username)
	}
	return nil
}

// Purge removes everything the host helper placed on this host, following
// isolation spec 14.12 step 2:
//  1. Write drain mark "purge" under place.lock (refusing all new starts).
//  2. Unless a.Force, refuse with "unsaved" if any worktree has uncommitted or
//     unpushed work or any sandbox has unpulled commits, clearing the mark.
//  3. Stop and delete every session and any lingering session units.
//  4. Disable and remove restore/idle units and revert the sessions slice.
//  5. Undo each entry of footprint.json, newest first.
//  6. Remove artefacts/, images/, worktrees/, RuntimeDir, StateDir, ConfigDir,
//     and finally DataDir (the helper's own folder), plus empty XDG parents.
//
// Agent login files are listed in PurgeResult.LoginFiles for the client to ask
// about; Purge never deletes them on its own.
func Purge(a api.PurgeArgs) (api.PurgeResult, error) {
	if err := CheckCaller(); err != nil {
		return api.PurgeResult{}, err
	}
	unlock, err := lockPlace()
	if err != nil {
		return api.PurgeResult{}, err
	}
	prevDrain, hadPrevDrain, derr := readDrainMark()
	if derr != nil {
		unlock()
		return api.PurgeResult{}, unreadableDrainError(derr)
	}
	if hadPrevDrain && prevDrain.Reason == DrainReasonPurge {
		unlock()
		return api.PurgeResult{}, UserError("busy", "another host purge is already running",
			"Wait for the running purge to finish, or inspect "+paths.DrainFile()+" if a prior purge crashed.")
	}
	purgeSince := time.Now().UTC()
	if err := writeDrainMarkAt(DrainReasonPurge, purgeSince); err != nil {
		unlock()
		return api.PurgeResult{}, fmt.Errorf("write purge drain mark: %w", err)
	}
	unlock()

	restoreDrain := func() error {
		u2, lerr := lockPlace()
		if lerr != nil {
			return fmt.Errorf("lock placement to restore drain mark: %w", lerr)
		}
		defer u2()
		cur, hasCur, rerr := readDrainMark()
		if rerr != nil {
			return fmt.Errorf("read current drain mark: %w", rerr)
		}
		if !hasCur || cur.Reason != DrainReasonPurge || !cur.Since.Equal(purgeSince) {
			return nil
		}
		if hadPrevDrain {
			return writeDrainMarkAt(prevDrain.Reason, prevDrain.Since)
		}
		return clearDrainMark()
	}

	if !a.Force {
		if unsaved := findUnsavedForPurge(); len(unsaved) > 0 {
			_ = restoreDrain()
			return api.PurgeResult{}, unsavedPurgeError(unsaved)
		}
		// Stop live sessions before the final unsaved-work check so running
		// agents cannot write uncommitted or unpulled work after preflight.
		if serr := stopAllSessionsForPurge(); serr != nil {
			_ = restoreDrain()
			return api.PurgeResult{}, serr
		}
		if unsaved := findUnsavedForPurge(); len(unsaved) > 0 {
			_ = restoreDrain()
			return api.PurgeResult{}, unsavedPurgeError(unsaved)
		}
	}

	res := api.PurgeResult{
		LoginFiles: existingAgentLoginFiles(),
	}
	footprintEntries, fpErr := LoadFootprint()
	if fpErr != nil {
		res.Warnings = append(res.Warnings, "footprint ledger: "+fpErr.Error())
	}

	keepWorktrees, keepStateDir := purgeAllSessions(a.Force, &res)
	if keepStateDir {
		res.Warnings = append(res.Warnings, "kept shared host directories, units and runtime files because one or more sessions could not be removed")
		if rerr := restoreDrain(); rerr != nil {
			res.Warnings = append(res.Warnings, "restore drain mark after partial purge: "+rerr.Error())
		}
		return api.PurgeResult{}, incompletePurgeError(res)
	}
	purgeUnitsAndSlice(&res)
	undoFootprint(footprintEntries, &res)
	purgeHostDirs(a.Force, keepWorktrees, keepStateDir, &res)
	return res, nil
}

func incompletePurgeError(res api.PurgeResult) *proto.Error {
	var msg strings.Builder
	msg.WriteString("could not remove every session on this host")
	if len(res.Kept) > 0 {
		msg.WriteString("; kept: ")
		msg.WriteString(strings.Join(res.Kept, "; "))
	}
	hint := fmt.Sprintf("Wait for busy session operations to finish or stop lingering processes, then run `%s host rm <host> --purge` again.", brand.Name)
	pe := UserError("purge_incomplete", msg.String(), hint)
	if raw, err := json.Marshal(res); err == nil {
		pe.Data = raw
	}
	return pe
}

func existingAgentLoginFiles() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, a := range agents.All() {
		if a.Setup == nil {
			continue
		}
		for _, f := range a.Setup.LoginFiles {
			if f == "" || seen[f] {
				continue
			}
			full := agents.HomePath(f, home)
			if strings.HasSuffix(f, "/") {
				if st, err := os.Lstat(full); err == nil && st.Mode()&os.ModeSymlink == 0 && st.IsDir() {
					seen[f] = true
					out = append(out, f)
				}
				continue
			}
			if st, err := os.Stat(full); err == nil && !st.IsDir() {
				seen[f] = true
				out = append(out, f)
			}
		}
	}
	slices.Sort(out)
	return out
}

func stopAllSessionsForPurge() error {
	ids, err := listSessionIDs()
	if err != nil {
		return UserError("read", "cannot list sessions on host: "+err.Error(), "Check permissions on the host state folder.")
	}
	for _, id := range ids {
		unlock, lerr := lockSessionWait(id, 5*time.Second)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) || isProtoErrorCode(lerr, "not_found") {
				continue
			}
			return lerr
		}
		m, _ := LoadManifest(id)
		var serr error
		if alive(id) || (m != nil && (m.Run.Unit != "" || m.Run.HolderPID > 0)) {
			serr = stopHolderChecked(id, m)
		}
		unlock()
		if serr != nil {
			return serr
		}
	}
	return nil
}

func purgeAllSessions(force bool, res *api.PurgeResult) (keepWorktrees, keepStateDir bool) {
	ids, err := listSessionIDs()
	if err != nil {
		res.Warnings = append(res.Warnings, "list sessions: "+err.Error())
		res.Kept = append(res.Kept, fmt.Sprintf("%s (%v)", homeRel(paths.SessionsDir(), ""), err))
		return true, true
	}
	var primaries, children []string
	for _, id := range ids {
		if m, merr := LoadManifest(id); merr == nil && m.SandboxOf != "" {
			children = append(children, id)
		} else {
			primaries = append(primaries, id)
		}
	}
	sort.Strings(children)
	sort.Strings(primaries)
	// Remove child sessions before primaries so child manifests and sockets
	// are cleaned up before their parent sandbox directory disappears.
	for _, id := range append(children, primaries...) {
		kw, ks := purgeOneSession(id, force, res)
		keepWorktrees = keepWorktrees || kw
		keepStateDir = keepStateDir || ks
	}
	if !keepStateDir {
		stopRemainingSessionUnits(res)
	}
	return keepWorktrees, keepStateDir
}

func purgeOneSession(id string, force bool, res *api.PurgeResult) (keepWorktree, keepStateDir bool) {
	dir := paths.SessionDir(id)
	if !exists(dir) {
		return false, false
	}
	unlock, lerr := lockSessionWait(id, 5*time.Second)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) || isProtoErrorCode(lerr, "not_found") {
			return false, false
		}
		res.Kept = append(res.Kept, fmt.Sprintf("%s (%v)", homeRel(dir, ""), lerr))
		return true, true
	}
	defer unlock()

	m, _ := LoadManifest(id)
	if serr := stopHolderChecked(id, m); serr != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("session %s stop: %v", id, serr))
		res.Kept = append(res.Kept, fmt.Sprintf("%s (%v)", homeRel(dir, ""), serr))
		return true, true
	}
	if derr := destroyOwnAccountSession(id, m); derr != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("session %s slot: %v", id, derr))
		res.Kept = append(res.Kept, fmt.Sprintf("%s (%v)", homeRel(dir, ""), derr))
		return true, true
	}
	if m != nil && m.SandboxOf == "" && m.Git != nil && m.Git.CreatedBy && exists(m.Git.Worktree) {
		if force {
			if _, err := gitOp(gitOpWorktreeDiscard, gitOpRequest{Git: m.Git}); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("worktree %s: %v", homeRel(m.Git.Worktree, ""), err))
			}
		} else if msg, kept := removeWorktree(m.Git); kept != nil || worktreeMsgKept(msg) {
			keepWorktree = true
			reason := msg
			if kept != nil {
				reason = kept.Message
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("worktree %s: %s", homeRel(m.Git.Worktree, ""), reason))
			res.Kept = append(res.Kept, fmt.Sprintf("%s (%s)", homeRel(m.Git.Worktree, ""), reason))
		}
	}
	if err := removeSessionDir(dir); err != nil {
		keepWorktree = true
		keepStateDir = true
		res.Kept = append(res.Kept, fmt.Sprintf("%s (%v)", homeRel(dir, ""), err))
	} else {
		res.RemovedSessions = append(res.RemovedSessions, id)
	}
	if m != nil && m.SandboxOf == "" && usesSupervisor(m) {
		cleanWalledRuntimeFiles(id)
	}
	_ = os.Remove(paths.Socket(id))
	_ = os.Remove(paths.HookSocket(id))
	RemoveResourceStats(id)
	return keepWorktree, keepStateDir
}

func stopRemainingSessionUnits(res *api.PurgeResult) {
	if !SystemdUser() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := systemctl(ctx, "list-units", "--all", "--no-legend", "--plain", brand.UnitPrefix+"*.service")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.HasPrefix(fields[0], brand.UnitPrefix) {
			continue
		}
		unit := fields[0]
		stopUnit(unit)
		res.Removed = append(res.Removed, "unit "+unit)
	}
}

func purgeUnitsAndSlice(res *api.PurgeResult) {
	sd := SystemdUser()
	home, _ := os.UserHomeDir()
	unitDir := userUnitDir()
	units := []string{restoreUnit(), idleUnit("timer"), idleUnit("service")}
	removedAnyUnit := false
	for _, u := range units {
		p := filepath.Join(unitDir, u)
		existed := exists(p)
		if sd {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_, _ = systemctl(ctx, "disable", "--now", u)
			cancel()
		}
		if existed {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				res.Kept = append(res.Kept, fmt.Sprintf("%s (%v)", homeRel(p, home), err))
			} else {
				removedAnyUnit = true
				res.Removed = append(res.Removed, homeRel(p, home))
			}
		}
	}
	if sd {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = systemctl(ctx, "daemon-reload")
		cancel()
		ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
		if _, err := systemctl(ctx2, "revert", brand.Slice); err == nil {
			res.Removed = append(res.Removed, "reverted "+brand.Slice)
		}
		cancel2()
	}
	if removedAnyUnit && home != "" {
		removeEmptyParents(unitDir, home)
	}
}

func worktreeMsgKept(msg string) bool {
	return strings.HasPrefix(msg, "kept the worktree")
}

func hasRemainingWorktrees(wtDir string) bool {
	repoDirs, err := os.ReadDir(wtDir)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	for _, rd := range repoDirs {
		if !rd.IsDir() {
			continue
		}
		wts, err := os.ReadDir(filepath.Join(wtDir, rd.Name()))
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return true
			}
			continue
		}
		for _, wt := range wts {
			if wt.IsDir() && exists(filepath.Join(wtDir, rd.Name(), wt.Name(), ".git")) {
				return true
			}
		}
	}
	return false
}

func purgeHostDirs(force, keepWorktrees, keepStateDir bool, res *api.PurgeResult) {
	home, _ := os.UserHomeDir()
	wtDir := filepath.Clean(WorktreesDir())
	dataDir := filepath.Clean(paths.DataDir())
	stateDir := filepath.Clean(paths.StateDir())
	if !force && !keepWorktrees && hasRemainingWorktrees(wtDir) {
		keepWorktrees = true
		res.Kept = append(res.Kept, homeRel(wtDir, home)+" (contains retained worktrees)")
	}
	// Remove helper subdirectories and state/config folders before DataDir
	// itself (spec 14.12 step 2.5–2.6). Removing DataDir last unlinks our own
	// binary while we still execute in memory so we can send the reply.
	targets := []string{
		paths.ArtefactsDir(),
		paths.ImagesDir(),
		WorktreesDir(),
		paths.RuntimeDir(),
		paths.StateDir(),
		paths.ConfigDir(),
		paths.DataDir(),
	}
	seen := map[string]bool{}
	for _, dir := range targets {
		clean := filepath.Clean(dir)
		if dir == "" || seen[clean] || !exists(clean) {
			continue
		}
		seen[clean] = true
		purgeHostTargetDir(clean, wtDir, dataDir, stateDir, home, keepWorktrees, keepStateDir, res)
	}
	purgeEmptyXDGParents(home)
}

func purgeHostTargetDir(clean, wtDir, dataDir, stateDir, home string, keepWorktrees, keepStateDir bool, res *api.PurgeResult) {
	if (keepWorktrees && clean == wtDir) || (keepStateDir && clean == stateDir) {
		return
	}
	if keepWorktrees && clean == dataDir && strings.HasPrefix(wtDir, dataDir+string(filepath.Separator)) {
		purgeDataDirExceptWorktrees(dataDir, wtDir, home, res)
		return
	}
	if err := removeSessionDir(clean); err != nil {
		res.Kept = append(res.Kept, fmt.Sprintf("%s (%v)", homeRel(clean, home), err))
		return
	}
	res.Removed = append(res.Removed, homeRel(clean, home))
}

func purgeDataDirExceptWorktrees(dataDir, wtDir, home string, res *api.PurgeResult) {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			res.Kept = append(res.Kept, fmt.Sprintf("%s (%v)", homeRel(dataDir, home), err))
		}
		return
	}
	for _, e := range entries {
		p := filepath.Join(dataDir, e.Name())
		if filepath.Clean(p) == wtDir {
			continue
		}
		if err := removeSessionDir(p); err != nil {
			res.Kept = append(res.Kept, fmt.Sprintf("%s (%v)", homeRel(p, home), err))
			continue
		}
		res.Removed = append(res.Removed, homeRel(p, home))
	}
}

func purgeEmptyXDGParents(home string) {
	if home == "" {
		return
	}
	// Remove empty XDG parent folders created solely for our directories.
	// os.Remove never removes non-empty directories, so user data stays untouched.
	for _, dir := range []string{
		filepath.Dir(paths.DataDir()),
		filepath.Dir(paths.StateDir()),
		filepath.Dir(paths.ConfigDir()),
	} {
		removeEmptyParents(dir, home)
	}
}
