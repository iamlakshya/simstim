package guest

import (
	"context"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/api"
)

const (
	refsCollectTimeout   = 2 * time.Second
	maxGuestRefs         = 128
	maxGuestRefNameRunes = 256
	refsEnvelopeOverhead = 512
	maxGuestRefsBytes    = MaxCtlMessageBytes - refsEnvelopeOverhead
)

// collectRefs reads local git branch heads in the session's workspace as a
// best-effort guest claim for checkpoint sidecars and `rewind --list`
// (isolation spec 10.3, 21.2). It never runs hooks and bounds both runtime
// and ref count.
func (r *runner) collectRefs(ctx context.Context, sessionID string) map[string]string {
	if _, err := findGuestGit(); err != nil {
		return nil
	}

	r.mu.Lock()
	mh, err := r.resolveHolderLocked(sessionID)
	if err != nil {
		r.mu.Unlock()
		return nil
	}
	var ws, cwd string
	var env []string
	if mh != nil {
		ws = mh.workspaceGuest
		cwd = mh.cwd
		env = append([]string(nil), mh.env...)
	} else {
		ws = r.workspaceGuest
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
	usedBytes := 0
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
			name := prefix + fields[0]
			oid := fields[1]
			if utf8.RuneCountInString(name) > maxGuestRefNameRunes || !api.IsValidGitOID(oid) {
				continue
			}
			cost := jsonStringCost(name) + jsonStringCost(oid) + 1
			if usedBytes+cost > maxGuestRefsBytes {
				return out
			}
			out[name] = oid
			usedBytes += cost
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
