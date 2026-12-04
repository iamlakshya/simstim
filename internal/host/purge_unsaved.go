package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
)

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
	var out []api.PurgeUnsaved
	sessDir := paths.SessionsDir()
	entries, rerr := os.ReadDir(sessDir)
	if rerr != nil {
		if !errors.Is(rerr, os.ErrNotExist) {
			out = append(out, api.PurgeUnsaved{
				Kind:   "sandbox",
				Path:   sessDir,
				Detail: "could not inspect sessions directory: " + rerr.Error(),
			})
		}
		return out
	}
	for _, e := range entries {
		if !e.IsDir() || !validID(e.Name()) {
			continue
		}
		id := e.Name()
		m, err := LoadManifest(id)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && !exists(paths.SessionDir(id)) {
				continue
			}
			out = append(out, api.PurgeUnsaved{
				SessionID: id,
				Kind:      "sandbox",
				Path:      paths.SessionDir(id),
				Detail:    "could not read session manifest: " + err.Error(),
			})
			continue
		}
		if m.SandboxOf != "" {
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
	if n, err := UnpulledCommits(m); err != nil {
		return api.PurgeUnsaved{
			SessionID:   m.ID,
			SessionName: m.Name,
			Kind:        "sandbox",
			Path:        m.HostDir(),
			Detail:      "could not check unpulled commits: " + err.Error(),
		}, true
	} else if n > 0 {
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
	wtRoot := WorktreesDir()
	repoDirs, err := os.ReadDir(wtRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return []api.PurgeUnsaved{{
			Kind:   "worktree",
			Path:   wtRoot,
			Detail: "could not inspect worktrees directory: " + err.Error(),
		}}
	}
	var out []api.PurgeUnsaved
	for _, rd := range repoDirs {
		if !rd.IsDir() {
			continue
		}
		wtParent := filepath.Join(wtRoot, rd.Name())
		wts, err := os.ReadDir(wtParent)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				out = append(out, api.PurgeUnsaved{
					Kind:   "worktree",
					Path:   wtParent,
					Detail: "could not inspect worktree directory: " + err.Error(),
				})
			}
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
