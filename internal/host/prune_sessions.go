package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

type unpulledArgs struct {
	Dir         string   `json:"dir"`
	Base        string   `json:"base,omitempty"`
	Pulled      []string `json:"pulled,omitempty"`
	AllBranches bool     `json:"all_branches,omitempty"`
	Branch      string   `json:"branch,omitempty"`
}

// unpulledCount runs inside git-op (with gitSafe: hooks and fsmonitor off,
// version gate, systemd scope and timeout) to count commits in a.Dir ahead of
// a.Base and any already-pulled commit OIDs in a.Pulled.
func unpulledCount(ctx context.Context, a *unpulledArgs) (int, error) {
	if a == nil || a.Dir == "" {
		return 0, nil
	}
	if _, err := exec.LookPath("git"); err != nil {
		return 0, fmt.Errorf("git not installed: %w", err)
	}
	if err := gitVersionGate(ctx); err != nil {
		return 0, err
	}
	if _, err := gitRun(ctx, a.Dir, "rev-parse", "--verify", "HEAD"); err != nil {
		return 0, fmt.Errorf("no HEAD commit: %w", err)
	}
	args := []string{"rev-list", "--count"}
	if a.AllBranches {
		args = append(args, "--branches")
	}
	args = append(args, "HEAD")
	if !a.AllBranches && a.Branch != "" {
		ref := "refs/heads/" + a.Branch
		if _, err := gitRun(ctx, a.Dir, "rev-parse", "--verify", "--end-of-options", ref); err == nil {
			args = append(args, ref)
		}
	}
	if a.Base != "" && api.IsValidGitOID(a.Base) {
		if _, err := gitRun(ctx, a.Dir, "cat-file", "-e", a.Base+"^{commit}"); err == nil {
			args = append(args, "^"+a.Base)
		}
	}
	for _, oid := range a.Pulled {
		if api.IsValidGitOID(oid) {
			if _, err := gitRun(ctx, a.Dir, "cat-file", "-e", oid+"^{commit}"); err == nil {
				args = append(args, "^"+oid)
			}
		}
	}
	out, err := gitRun(ctx, a.Dir, args...)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		return 0, fmt.Errorf("parse rev-list count: %w", err)
	}
	if n < 0 {
		return 0, nil
	}
	return n, nil
}

// UnpulledCommits counts commits in session m's seeded repositories, managed
// worktree, or session work directory that have not yet been pulled to the
// laptop (spec 17.6). Every git call runs through git-op (spec 19.3).
// It returns a non-nil error whenever repository inspection fails (including
// microVM guest-disk repositories that cannot be checked on the host), so
// destructive callers fail closed and preserve the session.
func UnpulledCommits(m *Manifest) (int, error) {
	if m == nil {
		return 0, nil
	}
	if isMicroVM(m) && (len(m.SeedRepos) > 0 || len(m.SeedHeads) > 0) {
		return 0, fmt.Errorf("microvm session %s repositories live inside the guest disk and cannot be inspected on the host", m.ID)
	}
	total := 0
	checked := map[string]bool{}
	for _, r := range m.SeedRepos {
		n, err := unpulledCommitsInDir(m, checked, r.Dir, r.SeedHead, true, true, "")
		if err != nil {
			return 0, err
		}
		total += n
	}
	if m.Git != nil && m.Git.Worktree != "" {
		n, err := unpulledCommitsInDir(m, checked, m.Git.Worktree, m.Git.BaseSHA, false, false, m.Git.Branch)
		if err != nil {
			return 0, err
		}
		total += n
	}
	if m.Wall != nil && m.Wall.WorkspaceHost != "" && isInsideWorkDir(m.ID, m.Wall.WorkspaceHost) {
		n, err := unpulledCommitsInDir(m, checked, m.Wall.WorkspaceHost, "", false, true, "")
		if err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

func unpulledCommitsInDir(m *Manifest, checked map[string]bool, dir, base string, requireRepo, allBranches bool, branch string) (int, error) {
	if dir == "" {
		return 0, nil
	}
	clean := filepath.Clean(dir)
	if checked[clean] {
		return 0, nil
	}
	checked[clean] = true
	if _, err := os.Stat(filepath.Join(clean, ".git")); err != nil {
		if errors.Is(err, os.ErrNotExist) && !requireRepo {
			return 0, nil
		}
		return 0, fmt.Errorf("inspect repository %s: %w", clean, err)
	}
	if base == "" && len(m.SeedHeads) > 0 {
		if sha := m.SeedHeads[hostToGuestPath(m, clean)]; sha != "" {
			base = sha
		} else if sha := m.SeedHeads[clean]; sha != "" {
			base = sha
		}
	}
	ans, err := gitOp(gitOpUnpulledCount, gitOpRequest{
		Unpulled: &unpulledArgs{
			Dir:         clean,
			Base:        base,
			Pulled:      m.Pulled,
			AllBranches: allBranches,
			Branch:      branch,
		},
	})
	if err != nil {
		return 0, fmt.Errorf("count unpulled commits in %s: %w", clean, err)
	}
	if ans.Count > 0 {
		return ans.Count, nil
	}
	return 0, nil
}

func unpulledKeepMessage(name string, n int, err error) string {
	if err != nil {
		return fmt.Sprintf("%s could not be checked for unpulled commits (%v), so it stopped instead of being removed", name, err)
	}
	noun := "commits"
	if n == 1 {
		noun = "commit"
	}
	return fmt.Sprintf("%s has %d %s that you have not pulled, so it stopped instead of being removed", name, n, noun)
}

func isInsideWorkDir(id, p string) bool {
	work := filepath.Clean(paths.WorkDir(id))
	clean := filepath.Clean(p)
	return clean == work || strings.HasPrefix(clean, work+string(filepath.Separator))
}

// FinishSession finishes a throwaway (`new --rm`) session once its program has
// ended: holds op.lock across stopping the live session, checking unpulled
// commits, and either keeping it stopped or deleting it via deleteSessionLocked
// (isolation spec 17.6).
func FinishSession(id string) (api.SessionFinishResult, error) {
	if err := CheckCaller(); err != nil {
		return api.SessionFinishResult{}, err
	}
	if !validID(id) {
		return api.SessionFinishResult{}, UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	unlock, err := lockSession(id)
	if err != nil {
		return api.SessionFinishResult{}, err
	}
	defer unlock()

	m, err := LoadManifest(id)
	if err != nil {
		return api.SessionFinishResult{}, UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	if alive(id) || m.Run.Unit != "" || m.Run.HolderPID > 0 {
		if usesSupervisor(m) && m.SandboxOf == "" {
			if _, serr := stopWalledHolderChecked(id, m); serr != nil {
				return api.SessionFinishResult{}, serr
			}
		} else {
			if serr := stopHolderChecked(id, m); serr != nil {
				return api.SessionFinishResult{}, serr
			}
		}
		if reloaded, rerr := LoadManifest(id); rerr == nil {
			m = reloaded
		}
	}
	name := m.Name
	if name == "" {
		name = m.ID
	}
	if n, uerr := UnpulledCommits(m); uerr != nil || n > 0 {
		if usesSupervisor(m) && m.SandboxOf == "" {
			if _, err := stopSandbox(id, m, false); err != nil {
				return api.SessionFinishResult{}, err
			}
		} else {
			if _, err := stopUnwalledLocked(id, m); err != nil {
				return api.SessionFinishResult{}, err
			}
		}
		return api.SessionFinishResult{
			ID:              id,
			Name:            name,
			Action:          "stopped",
			UnpulledCommits: n,
			Message:         unpulledKeepMessage(name, n, uerr),
		}, nil
	}
	if err := deleteSessionLocked(id, nil, &DeleteResult{}); err != nil {
		return api.SessionFinishResult{}, err
	}
	return api.SessionFinishResult{
		ID:     id,
		Name:   name,
		Action: "removed",
	}, nil
}

// PruneSessions lists or removes stopped sessions on this host that have no commits
// waiting to be pulled, optionally filtered by StoppedBefore (spec 17.6).
// When DryRun is false it also prunes unreferenced images and old agents disks.
func PruneSessions(a api.PruneArgs) (api.PruneResult, error) {
	if err := CheckCaller(); err != nil {
		return api.PruneResult{}, err
	}
	ids, err := listSessionIDs()
	if err != nil {
		return api.PruneResult{}, fmt.Errorf("read sessions: %w", err)
	}
	var candidates []*Manifest
	for _, id := range ids {
		m, err := LoadManifest(id)
		if err != nil {
			continue
		}
		if m.SandboxOf != "" || alive(m.ID) || m.Status.State != StateStopped {
			continue
		}
		if a.StoppedBefore != nil && !m.Status.Since.Before(*a.StoppedBefore) {
			continue
		}
		candidates = append(candidates, m)
	}
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Status.Since.Before(candidates[j].Status.Since)
	})

	res := api.PruneResult{Sessions: []api.PruneSession{}}
	for _, m := range candidates {
		if a.DryRun {
			res.Sessions = append(res.Sessions, pruneDryRunRow(m))
			continue
		}
		if row, include := pruneOneCandidate(m, a.StoppedBefore); include {
			res.Sessions = append(res.Sessions, row)
		}
	}
	if !a.DryRun {
		removed, perr := PruneImages()
		if perr != nil {
			return res, perr
		}
		if len(removed) > 0 {
			res.RemovedImages = removed
		}
	}
	return res, nil
}

func pruneDryRunRow(m *Manifest) api.PruneSession {
	row := api.PruneSession{
		ID:        m.ID,
		Name:      m.Name,
		Agent:     m.Agent.Kind,
		State:     m.Status.State,
		StoppedAt: m.Status.Since,
	}
	n, err := UnpulledCommits(m)
	if err != nil {
		row.Action = "kept"
		row.Reason = "could not check unpulled commits: " + err.Error()
		return row
	}
	if n > 0 {
		noun := "commits"
		if n == 1 {
			noun = "commit"
		}
		row.UnpulledCommits = n
		row.Action = "kept"
		row.Reason = fmt.Sprintf("%d %s not pulled", n, noun)
		return row
	}
	row.Action = "would_remove"
	return row
}

// pruneOneCandidate holds op.lock across reloading the manifest, re-checking
// stopped state, cutoff, and unpulled commits, and deleting the session so a
// session resumed after initial selection is never deleted.
func pruneOneCandidate(cand *Manifest, cutoff *time.Time) (api.PruneSession, bool) {
	row := api.PruneSession{
		ID:        cand.ID,
		Name:      cand.Name,
		Agent:     cand.Agent.Kind,
		State:     cand.Status.State,
		StoppedAt: cand.Status.Since,
	}
	unlock, err := lockSession(cand.ID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || isProtoErrorCode(err, "not_found") {
			return api.PruneSession{}, false
		}
		row.Action = "error"
		row.Error = err.Error()
		return row, true
	}
	defer unlock()

	m, err := LoadManifest(cand.ID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return api.PruneSession{}, false
		}
		row.Action = "error"
		row.Error = err.Error()
		return row, true
	}
	if m.SandboxOf != "" || alive(m.ID) || m.Status.State != StateStopped {
		return api.PruneSession{}, false
	}
	if cutoff != nil && !m.Status.Since.Before(*cutoff) {
		return api.PruneSession{}, false
	}
	row.Name = m.Name
	row.Agent = m.Agent.Kind
	row.State = m.Status.State
	row.StoppedAt = m.Status.Since

	n, uerr := UnpulledCommits(m)
	if uerr != nil {
		row.Action = "kept"
		row.Reason = "could not check unpulled commits: " + uerr.Error()
		return row, true
	}
	if n > 0 {
		noun := "commits"
		if n == 1 {
			noun = "commit"
		}
		row.UnpulledCommits = n
		row.Action = "kept"
		row.Reason = fmt.Sprintf("%d %s not pulled", n, noun)
		return row, true
	}
	var delRes DeleteResult
	expectedName := m.Name
	if err := deleteSessionLocked(m.ID, &expectedName, &delRes); err != nil {
		row.Action = "error"
		row.Error = err.Error()
		return row, true
	}
	row.Action = "removed"
	return row, true
}

// finishDetachedOnExit removes or stops an unwalled throwaway (`new --rm`)
// session when its program exits with no client attached (spec 17.6).
func (h *Holder) finishDetachedOnExit() {
	unlock, lerr := lockSessionWait(h.id, 5*time.Second)
	if lerr != nil {
		h.finishDetachedKeepStopped(nil, "kept session: could not lock session for removal ("+lerr.Error()+")", true, nil)
		return
	}
	m, err := LoadManifest(h.id)
	if err != nil {
		unlock()
		return
	}
	if n, uerr := UnpulledCommits(m); uerr != nil || n > 0 {
		h.finishDetachedKeepStopped(m, unpulledKeepMessage(m.Name, n, uerr), true, unlock)
		return
	}
	if m.Git != nil {
		msg, kept := removeWorktree(m.Git)
		if kept != nil || worktreeMsgKept(msg) {
			h.finishDetachedKeepStopped(m, worktreeKeepReason(m.Name, msg, kept), true, unlock)
			return
		}
	}
	h.closeSockets()
	h.closeAlerts()
	if err := removeSessionDir(paths.SessionDir(h.id)); err != nil {
		h.finishDetachedKeepStopped(m, fmt.Sprintf("kept session %s: could not remove session files (%v)", m.Name, err), false, unlock)
		return
	}
	RemoveResourceStats(h.id)
	recordSessionRemoved(h.id, m)
	unlock()
	os.Exit(0)
}

func (h *Holder) finishDetachedKeepStopped(m *Manifest, reason string, closeIO bool, unlock func()) {
	since := time.Now().UTC()
	if m != nil && !m.Status.Since.IsZero() {
		since = m.Status.Since
	}
	h.mu.Lock()
	h.m.Status = Status{
		State:  StateStopped,
		Since:  since,
		Source: "user",
		Reason: reason,
	}
	h.m.Run.HolderPID, h.m.Run.AgentPID, h.m.Run.Unit = 0, 0, ""
	snap := *h.m
	h.mu.Unlock()
	_ = h.save(&snap, true)
	if closeIO {
		h.closeSockets()
		h.closeAlerts()
	}
	if unlock != nil {
		unlock()
	}
	os.Exit(0)
}

// FinishDetachedWalledOnExit removes or stops a walled throwaway (`new --rm`)
// session from inside its supervisor when its program exits with no client
// attached (spec 17.6). It reports whether the session was removed.
func FinishDetachedWalledOnExit(id string) (removed bool, stopReason string) {
	return FinishDetachedWalledOnExitWith(id, nil)
}

// FinishDetachedWalledOnExitWith is like FinishDetachedWalledOnExit, invoking
// beforeRemove (when non-nil) once removal is confirmed and immediately before
// removing the session directory so callers can drain per-session resources
// such as alert dispatchers without closing them on the kept-stopped path.
func FinishDetachedWalledOnExitWith(id string, beforeRemove func()) (removed bool, stopReason string) {
	unlock, lerr := lockSessionWait(id, 5*time.Second)
	if lerr != nil {
		return false, "kept session: could not lock session for removal (" + lerr.Error() + ")"
	}
	defer unlock()
	m, err := LoadManifest(id)
	if err != nil {
		return false, ""
	}
	if n, uerr := UnpulledCommits(m); uerr != nil || n > 0 {
		return false, unpulledKeepMessage(m.Name, n, uerr)
	}
	removed, keepReason, _ := removeStoppedSessionFilesLocked(id, m, true, beforeRemove, nil)
	return removed, keepReason
}
