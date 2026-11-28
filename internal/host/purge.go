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
	if err := writeDrainMark(DrainReasonPurge); err != nil {
		unlock()
		return api.PurgeResult{}, fmt.Errorf("write purge drain mark: %w", err)
	}
	unlock()

	if !a.Force {
		if unsaved := findUnsavedForPurge(); len(unsaved) > 0 {
			if u2, lerr := lockPlace(); lerr == nil {
				_ = clearDrainMark()
				u2()
			} else {
				_ = os.Remove(paths.DrainFile())
			}
			return api.PurgeResult{}, unsavedPurgeError(unsaved)
		}
	}

	footprintEntries, _ := LoadFootprint()
	res := api.PurgeResult{
		LoginFiles: existingAgentLoginFiles(),
	}

	purgeAllSessions(a.Force, &res)
	purgeUnitsAndSlice(&res)
	undoFootprint(footprintEntries, &res)
	purgeHostDirs(&res)
	return res, nil
}

// findUnsavedForPurge inspects every session and leftover worktree for
// uncommitted/unpushed work or unpulled commits (isolation spec 14.12).
func findUnsavedForPurge() []api.PurgeUnsaved {
	checkedWorktrees := map[string]bool{}
	out := findUnsavedSessions(checkedWorktrees)
	out = append(out, findUnsavedOrphanWorktrees(checkedWorktrees)...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].SessionID < out[j].SessionID
	})
	return out
}

func findUnsavedSessions(checkedWorktrees map[string]bool) []api.PurgeUnsaved {
	entries, err := os.ReadDir(paths.SessionsDir())
	if err != nil {
		return nil
	}
	var out []api.PurgeUnsaved
	for _, e := range entries {
		if !e.IsDir() || !validID(e.Name()) {
			continue
		}
		m, err := LoadManifest(e.Name())
		if err != nil || m.SandboxOf != "" {
			continue
		}
		if item, ok := checkSessionUnsaved(m, checkedWorktrees); ok {
			out = append(out, item)
		}
	}
	return out
}

func checkSessionUnsaved(m *Manifest, checkedWorktrees map[string]bool) (api.PurgeUnsaved, bool) {
	if m.Git != nil && m.Git.CreatedBy && m.Git.Worktree != "" && exists(m.Git.Worktree) {
		checkedWorktrees[filepath.Clean(m.Git.Worktree)] = true
		detail, err := checkWorktreeUnsaved(&worktreeCheckArgs{
			RepoRoot: m.Git.RepoRoot,
			Worktree: m.Git.Worktree,
			Branch:   m.Git.Branch,
			BaseSHA:  m.Git.BaseSHA,
		})
		if err != nil {
			return api.PurgeUnsaved{
				SessionID:   m.ID,
				SessionName: m.Name,
				Kind:        "worktree",
				Path:        m.Git.Worktree,
				Detail:      "could not check worktree: " + err.Error(),
			}, true
		}
		if detail != "" {
			return api.PurgeUnsaved{
				SessionID:   m.ID,
				SessionName: m.Name,
				Kind:        "worktree",
				Path:        m.Git.Worktree,
				Detail:      detail,
			}, true
		}
	}
	if n := UnpulledCommits(m); n > 0 {
		return api.PurgeUnsaved{
			SessionID:   m.ID,
			SessionName: m.Name,
			Kind:        "sandbox",
			Path:        m.HostDir(),
			Detail:      plural(n, "commit not pulled", "commits not pulled"),
		}, true
	}
	return api.PurgeUnsaved{}, false
}

func findUnsavedOrphanWorktrees(checkedWorktrees map[string]bool) []api.PurgeUnsaved {
	repoDirs, err := os.ReadDir(WorktreesDir())
	if err != nil {
		return nil
	}
	var out []api.PurgeUnsaved
	for _, rd := range repoDirs {
		if !rd.IsDir() {
			continue
		}
		wtParent := filepath.Join(WorktreesDir(), rd.Name())
		wts, err := os.ReadDir(wtParent)
		if err != nil {
			continue
		}
		for _, wt := range wts {
			if !wt.IsDir() {
				continue
			}
			wtPath := filepath.Clean(filepath.Join(wtParent, wt.Name()))
			if checkedWorktrees[wtPath] || !exists(filepath.Join(wtPath, ".git")) {
				continue
			}
			checkedWorktrees[wtPath] = true
			if item, ok := checkOrphanWorktree(wtPath); ok {
				out = append(out, item)
			}
		}
	}
	return out
}

func checkOrphanWorktree(wtPath string) (api.PurgeUnsaved, bool) {
	detail, err := checkWorktreeUnsaved(&worktreeCheckArgs{Worktree: wtPath})
	if err != nil {
		return api.PurgeUnsaved{
			Kind:   "worktree",
			Path:   wtPath,
			Detail: "could not check worktree: " + err.Error(),
		}, true
	}
	if detail == "" {
		return api.PurgeUnsaved{}, false
	}
	return api.PurgeUnsaved{
		Kind:   "worktree",
		Path:   wtPath,
		Detail: detail,
	}, true
}

func unsavedPurgeError(items []api.PurgeUnsaved) error {
	parts := make([]string, 0, len(items))
	for _, it := range items {
		label := homeRel(it.Path, "")
		if label == "" {
			label = it.SessionName
		}
		if it.SessionID != "" {
			if it.SessionName != "" {
				label = fmt.Sprintf("%s (%s)", label, it.SessionID)
			} else {
				label = it.SessionID
			}
		}
		parts = append(parts, fmt.Sprintf("%s (%s)", label, it.Detail))
	}
	msg := "this host has unsaved work: " + strings.Join(parts, "; ")
	if len(items) == 1 && items[0].Kind == "worktree" {
		msg = fmt.Sprintf("this host has a worktree with work that is not pushed: %s (%s)", homeRel(items[0].Path, ""), items[0].Detail)
	}
	hint := "Pull or push the work and run purge again, or add --force."
	if len(items) > 0 && items[0].SessionID != "" {
		hint = fmt.Sprintf("Run `%s pull <host>/%s` then purge again, or add --force.", brand.Name, items[0].SessionID)
	}
	pe := UserError("unsaved", msg, hint)
	pe.Data, _ = json.Marshal(items)
	return pe
}

func existingAgentLoginFiles() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, a := range agents.Table {
		if a.Setup == nil {
			continue
		}
		for _, f := range a.Setup.LoginFiles {
			if f == "" || seen[f] {
				continue
			}
			full := agents.HomePath(f, home)
			if st, err := os.Stat(full); err == nil && !st.IsDir() {
				seen[f] = true
				out = append(out, f)
			}
		}
	}
	slices.Sort(out)
	return out
}

func purgeAllSessions(force bool, res *api.PurgeResult) {
	entries, err := os.ReadDir(paths.SessionsDir())
	if err == nil {
		var primaries, children []string
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			id := e.Name()
			if m, merr := LoadManifest(id); merr == nil && m.SandboxOf != "" {
				children = append(children, id)
			} else {
				primaries = append(primaries, id)
			}
		}
		sort.Strings(primaries)
		sort.Strings(children)
		for _, id := range append(primaries, children...) {
			purgeOneSession(id, force, res)
		}
	}
	stopRemainingSessionUnits(res)
}

func purgeOneSession(id string, force bool, res *api.PurgeResult) {
	dir := paths.SessionDir(id)
	if !exists(dir) {
		return
	}
	m, _ := LoadManifest(id)
	stopHolder(id, m)
	if m != nil && m.SandboxOf == "" && m.Git != nil && m.Git.CreatedBy && exists(m.Git.Worktree) {
		if force {
			if _, err := gitOp(gitOpWorktreeDiscard, gitOpRequest{Git: m.Git}); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("worktree %s: %v", homeRel(m.Git.Worktree, ""), err))
			}
		} else if _, kept := removeWorktree(m.Git); kept != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("worktree %s: %s", homeRel(m.Git.Worktree, ""), kept.Message))
		}
	}
	if err := removeSessionDir(dir); err != nil {
		res.Kept = append(res.Kept, fmt.Sprintf("%s (%v)", homeRel(dir, ""), err))
	} else {
		res.RemovedSessions = append(res.RemovedSessions, id)
	}
	if m != nil && m.SandboxOf == "" && isWalled(m) {
		cleanWalledRuntimeFiles(id)
	}
	_ = os.Remove(paths.Socket(id))
	_ = os.Remove(paths.HookSocket(id))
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

func undoFootprint(entries []FootprintEntry, res *api.PurgeResult) {
	home, _ := os.UserHomeDir()
	tiDir := filepath.Join(home, ".terminfo")
	for i := len(entries) - 1; i >= 0; i-- {
		undoFootprintEntry(entries[i], home, tiDir, res)
	}
}

func undoFootprintEntry(e FootprintEntry, home, tiDir string, res *api.PurgeResult) {
	switch e.Kind {
	case FootprintLinger:
		if e.Before != "off" || !SystemdUser() {
			return
		}
		if err := disableLingerFn(e.Target); err != nil {
			res.Kept = append(res.Kept, err.Error())
		} else {
			res.Removed = append(res.Removed, "linger for "+e.Target)
		}
	case FootprintTerminfo:
		if (e.Before != "absent" && e.Before != "dir_absent") || e.Path == "" || home == "" {
			return
		}
		clean := filepath.Clean(e.Path)
		if !strings.HasPrefix(clean, filepath.Clean(tiDir)+string(filepath.Separator)) {
			return
		}
		removeFootprintPath(clean, home, res)
	case FootprintUnit:
		if e.Before != "absent" || e.Path == "" || home == "" {
			return
		}
		removeFootprintPath(filepath.Clean(e.Path), home, res)
	case FootprintSlice:
		// Already reverted in purgeUnitsAndSlice.
	}
}

func removeFootprintPath(clean, home string, res *api.PurgeResult) {
	if exists(clean) {
		if err := os.Remove(clean); err != nil && !errors.Is(err, os.ErrNotExist) {
			res.Kept = append(res.Kept, fmt.Sprintf("%s (%v)", homeRel(clean, home), err))
		} else {
			res.Removed = append(res.Removed, homeRel(clean, home))
		}
	}
	removeEmptyParents(filepath.Dir(clean), home)
}

func purgeHostDirs(res *api.PurgeResult) {
	home, _ := os.UserHomeDir()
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
		if dir == "" {
			continue
		}
		clean := filepath.Clean(dir)
		if seen[clean] {
			continue
		}
		seen[clean] = true
		if !exists(clean) {
			continue
		}
		if err := removeSessionDir(clean); err != nil {
			res.Kept = append(res.Kept, fmt.Sprintf("%s (%v)", homeRel(clean, home), err))
		} else {
			res.Removed = append(res.Removed, homeRel(clean, home))
		}
	}
	if home != "" {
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
}
