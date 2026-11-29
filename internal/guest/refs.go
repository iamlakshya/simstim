package guest

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	refsCollectTimeout = 2 * time.Second
	maxGuestRefs       = 128
)

// collectRefs reads local git branch heads in the session's workspace as a
// best-effort guest claim for checkpoint sidecars and `rewind --list`
// (isolation spec 10.3, 21.2). It never runs hooks and bounds both runtime
// and ref count.
func (r *runner) collectRefs(ctx context.Context, sessionID string) map[string]string {
	if _, err := exec.LookPath("git"); err != nil {
		return nil
	}

	r.mu.Lock()
	var mh *managedHolder
	if sessionID != "" {
		mh = r.holders[sessionID]
	}
	if mh == nil {
		for _, h := range r.holders {
			mh = h
			break
		}
	}
	var ws, cwd string
	var env []string
	if mh != nil {
		ws = mh.workspaceGuest
		cwd = mh.cwd
		env = append([]string(nil), mh.env...)
	} else {
		cwd = r.baseCwd
		env = append([]string(nil), r.baseEnv...)
	}
	r.mu.Unlock()

	if ws == "" && cwd == "" {
		return nil
	}

	rctx, cancel := context.WithTimeout(ctx, refsCollectTimeout)
	defer cancel()

	gitEnv := withEnvVar(env, "GIT_TERMINAL_PROMPT", "0")
	repos := r.discoverForkRepos(rctx, StartReq{WorkspaceGuest: ws, Cwd: cwd}, gitEnv)
	if len(repos) == 0 {
		return nil
	}

	out := make(map[string]string)
	multi := len(repos) > 1
	for _, repoRoot := range repos {
		raw, err := r.runManagedGit(rctx, repoRoot, gitEnv,
			"-c", "core.fsmonitor=false",
			"for-each-ref", "--format=%(refname:short) %(objectname)", "refs/heads")
		if err != nil || strings.TrimSpace(raw) == "" {
			continue
		}
		prefix := ""
		if multi {
			prefix = filepath.Base(repoRoot) + ":"
		}
		for line := range strings.Lines(raw) {
			if len(out) >= maxGuestRefs {
				return out
			}
			fields := strings.Fields(line)
			if len(fields) != 2 {
				continue
			}
			out[prefix+fields[0]] = fields[1]
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
