package guest

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

// verifyGuestRunHook verifies that a walled session's repository setup or
// resume script inside the guest workspace matches the user-approved SHA-256
// before the holder executes it (decision 0067, spec 19.2). When verification
// fails, it returns empty hook and a terminal/log note explaining why it was
// skipped so the agent still starts safely.
func verifyGuestRunHook(ctx context.Context, a StartReq) (hook, kind, skipNote string) {
	if a.RunHook == "" {
		return "", "", ""
	}
	kind = a.RunHookKind
	if kind == "" {
		kind = "setup"
	}
	if a.RunHookSHA256 == "" {
		return a.RunHook, kind, ""
	}
	root := strings.TrimSpace(a.RunHookRoot)
	if root == "" {
		root = strings.TrimSpace(a.WorkspaceGuest)
	}
	if root == "" {
		return "", "", fmt.Sprintf("[%s: skipped %s: no workspace root to verify it against]", brand.Name, a.RunHook)
	}
	rel, ok := trimGuestRelPath(path.Clean(a.RunHook), path.Clean(root))
	if !ok || rel == "" {
		return "", "", fmt.Sprintf("[%s: skipped %s: script path leaves the session workspace]", brand.Name, a.RunHook)
	}
	if err := sandbox.VerifyScriptSHA256Context(ctx, root, filepath.FromSlash(rel), a.RunHookSHA256); err != nil {
		return "", "", fmt.Sprintf("[%s: skipped %s: %v]", brand.Name, a.RunHook, err)
	}
	return a.RunHook, kind, ""
}

func trimGuestRelPath(target, root string) (string, bool) {
	if root == "/" || root == "" {
		return "", false
	}
	prefix := root + "/"
	if !strings.HasPrefix(target, prefix) {
		return "", false
	}
	rel := strings.TrimPrefix(target, prefix)
	if rel == "" || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return rel, true
}

func (r *runner) emitAfterStart(ctx context.Context, startReplied <-chan struct{}, ev Event) {
	r.bgWG.Add(1)
	go func() {
		defer r.bgWG.Done()
		if startReplied != nil {
			select {
			case <-startReplied:
			case <-ctx.Done():
				return
			case <-r.stopCh:
				return
			}
		}
		r.sendEvent(ev)
	}()
}
