package guest

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

const forkRefsTimeout = 30 * time.Second

// renameForkBranches renames any local git branches under
// refs/heads/<brand>/<parentID>/ to refs/heads/<brand>/<childID>/ inside the
// forked workspace before the agent starts on its first boot (isolation spec 6.5).
// Because `git branch -m` updates symbolic HEAD when the renamed branch is
// checked out, subsequent commits land under the child's own prefix so `pull`
// and the `push` door see the child's branches.
func (r *runner) renameForkBranches(ctx context.Context, a StartReq, env []string) error {
	parentID := strings.TrimSpace(a.ForkFromID)
	childID := strings.TrimSpace(a.Session)
	if parentID == "" || childID == "" || parentID == childID {
		return nil
	}
	if !api.ValidSessionID(parentID) || !api.ValidSessionID(childID) {
		return nil
	}
	if _, err := findGuestGit(); err != nil {
		return nil
	}

	rctx, cancel := context.WithTimeout(ctx, forkRefsTimeout)
	defer cancel()

	gitEnv := withEnvVar(append([]string(nil), env...), "GIT_TERMINAL_PROMPT", "0")
	repos := r.discoverForkRepos(rctx, a, gitEnv)
	if err := rctx.Err(); err != nil {
		return err
	}
	if len(repos) == 0 {
		return nil
	}

	oldPrefix := brand.Name + "/" + parentID + "/"
	newPrefix := brand.Name + "/" + childID + "/"

	for _, repoRoot := range repos {
		if err := rctx.Err(); err != nil {
			return err
		}
		out, err := r.runManagedGit(rctx, repoRoot, gitEnv,
			"for-each-ref", "--format=%(refname:short)", "refs/heads/"+oldPrefix)
		if err != nil {
			if rctx.Err() != nil {
				return rctx.Err()
			}
			continue
		}
		if strings.TrimSpace(out) == "" {
			continue
		}
		changed := false
		for line := range strings.Lines(out) {
			oldBranch := strings.TrimSpace(line)
			rest, ok := strings.CutPrefix(oldBranch, oldPrefix)
			if !ok || rest == "" {
				continue
			}
			newBranch := newPrefix + rest
			if _, err := r.runManagedGit(rctx, repoRoot, gitEnv, "branch", "-m", "--", oldBranch, newBranch); err != nil {
				return fmt.Errorf("rename forked branch %s to %s in %s: %w", oldBranch, newBranch, repoRoot, err)
			}
			changed = true
		}
		if changed && r.opts.MicroVM {
			chownPathForAgent(filepath.Join(repoRoot, ".git"), "")
		}
	}
	return nil
}

func (r *runner) discoverForkRepos(ctx context.Context, a StartReq, env []string) []string {
	var candidates []string
	addCand := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		candidates = append(candidates, p)
	}
	ws := strings.TrimSpace(a.WorkspaceGuest)
	addCand(ws)
	if a.Cwd != "" && a.Cwd != ws {
		addCand(a.Cwd)
	}
	if ws != "" {
		if entries, err := os.ReadDir(ws); err == nil {
			for _, e := range entries {
				if e.IsDir() && e.Name() != ".git" {
					sub := filepath.Join(ws, e.Name())
					if _, serr := os.Stat(filepath.Join(sub, ".git")); serr == nil {
						addCand(sub)
					}
				}
			}
		}
	}

	seen := map[string]bool{}
	var roots []string
	for _, dir := range candidates {
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			continue
		}
		root, err := r.runManagedGit(ctx, dir, env, "rev-parse", "--show-toplevel")
		if err != nil || root == "" || seen[root] {
			continue
		}
		seen[root] = true
		roots = append(roots, root)
	}
	return roots
}
