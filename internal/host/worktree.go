package host

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

// GitInfo is the git part of a manifest, for a session that has its own worktree.
type GitInfo struct {
	RepoRoot  string `json:"repo_root"`
	Worktree  string `json:"worktree"`
	Branch    string `json:"branch"`
	BaseRef   string `json:"base_ref"`
	BaseSHA   string `json:"base_sha"`
	CreatedBy bool   `json:"created_by_us"`

	// skipped are the entries of .worktreeinclude that a new worktree did
	// not get, and why. The start writes them to the session's log.
	skipped []skippedCopy
}

var slugRE = regexp.MustCompile(`[^a-z0-9]+`)

// Slug turns a name into a branch-safe slug.
func Slug(s string) string {
	s = strings.Trim(slugRE.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > 40 {
		s = strings.TrimRight(s[:40], "-")
	}
	if s == "" {
		s = "task"
	}
	return s
}

// WorktreesDir holds the worktrees of all sessions.
func WorktreesDir() string { return filepath.Join(paths.DataDir(), "worktrees") }

// makeWorktree creates a git worktree for a new session: a new branch from base,
// in a folder of its own, locked while the session lives. git runs in a git
// operation's child. The copy of .worktreeinclude runs no git, so it runs
// here. When the add fails after it began, as when it runs past its
// deadline or StopGitOps stops it, makeWorktree removes what the add had
// begun, or says where it stays.
func makeWorktree(cwd, name, id, base string) (*GitInfo, error) {
	ans, err := gitOp(gitOpWorktreeAdd, gitOpRequest{Add: &worktreeAddArgs{Dir: cwd, Name: name, ID: id, Base: base}})
	if err != nil && ans.Plan != nil {
		return nil, rollBackWorktree(ans.Plan, err)
	}
	if err != nil {
		return nil, err
	}
	if ans.Git == nil {
		return nil, UserError("worktree", "git made no worktree", "Check the repository's state with git status.")
	}
	ans.Git.skipped = copyWorktreeInclude(ans.Git.RepoRoot, ans.Git.Worktree)
	return ans.Git, nil
}

// rollBackDeadline bounds the removal of a worktree whose add failed after
// it began, and re-locking a kept worktree whose removal failed after unlock.
// A project choice: neither checks out files.
const rollBackDeadline = 30 * time.Second

// rollBackWorktree removes the worktree and branch that a failed add had
// begun, through worktree.discard in a scope of its own. The plan names
// them: a branch and a folder of this session's own ID, which nothing else
// uses. It returns err, and when the removal fails, it adds where they stay.
func rollBackWorktree(plan *GitInfo, err error) error {
	if _, derr := gitOpWithin(findGitOp(gitOpWorktreeDiscard), gitOpRequest{Git: plan}, rollBackDeadline); derr != nil {
		return worktreeStays(err, plan)
	}
	return err
}

// addWorktree is worktree.add, in the git operation's child. Before the
// checkout, which runs a repository's filters, it gives plan the worktree
// that it is about to make.
func addWorktree(ctx context.Context, a *worktreeAddArgs, plan func(*GitInfo)) (*GitInfo, error) {
	if a == nil {
		return nil, UserError("bad_request", "worktree.add needs its arguments", "Send them as the request's add.")
	}
	if _, err := exec.LookPath("git"); err != nil {
		return nil, UserError("no_git", "git is not installed on this host", "Install git on the host, or start the session without a worktree.")
	}
	root, err := gitRun(ctx, a.Dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, notARepo(a.Dir, err)
	}
	base := a.Base
	if base == "" {
		base = "HEAD"
	}
	sha, err := gitRun(ctx, root, "rev-parse", "--verify", base+"^{commit}")
	if err != nil {
		return nil, UserError("bad_base", fmt.Sprintf("%s is not a commit in %s", base, root), "Pass an existing branch or commit as the base.")
	}
	// The checkout fires hooks, so the version gate comes before anything
	// is made.
	if err := gitVersionGate(ctx); err != nil {
		return nil, err
	}
	slug := Slug(a.Name)
	branch := brand.Name + "/" + slug + "-" + a.ID
	wt := filepath.Join(WorktreesDir(), filepath.Base(root), slug+"-"+a.ID)
	if err := os.MkdirAll(filepath.Dir(wt), 0o700); err != nil {
		return nil, UserError("worktree", "could not make the folder for the worktree: "+err.Error(), "Check the host's disk with the host doctor.")
	}
	// When the add fails, makeWorktree removes the plan's folder and
	// branch. So both must be new: this add's own, and nothing that was
	// there before.
	if _, err := os.Lstat(wt); !errors.Is(err, fs.ErrNotExist) {
		return nil, UserError("worktree", "the folder "+wt+" for the new worktree is already there", "Start the session again: a new start picks a new ID.")
	}
	switch gone, err := branchMissing(ctx, root, branch); {
	case err != nil:
		return nil, asUserError(err, "worktree", "Check the repository's state with git status.")
	case !gone:
		return nil, UserError("worktree", fmt.Sprintf("the branch %s is already in %s", branch, root), "Start the session again: a new start picks a new ID.")
	}
	g := &GitInfo{RepoRoot: root, Worktree: wt, Branch: branch, BaseRef: base, BaseSHA: sha, CreatedBy: true}
	if plan != nil {
		plan(g)
	}
	if _, err := gitRun(ctx, root, "worktree", "add", "-b", branch, wt, sha); err != nil {
		return nil, asUserError(err, "worktree", "Check the repository's state with git status.")
	}
	if _, err := gitRun(ctx, root, "worktree", "lock", "--reason", brand.DisplayName+" session "+a.ID, wt); err != nil {
		return nil, asUserError(err, "worktree", "Check the repository's state with git status.")
	}
	return g, nil
}

// removeWorktree removes a session's worktree and branch only when that loses
// nothing: no uncommitted changes and no commits beyond the base. It reports
// what it did, for the user, and the error that kept the worktree, if any,
// so that the client can name the host and give its hint. git runs in a git
// operation's child.
func removeWorktree(g *GitInfo) (string, *proto.Error) {
	if g == nil || !g.CreatedBy || !exists(g.Worktree) {
		return "", nil
	}
	ans, err := gitOp(gitOpWorktreeRemove, gitOpRequest{Git: g})
	if err != nil {
		if ans.Plan != nil && exists(ans.Plan.Worktree) {
			err = relockWorktree(ans.Plan, err)
		}
		if pe := asProtoError(err); pe != nil && pe.Code == "worktree_kept" {
			return pe.Message, pe
		}
		return keptWorktree(g, err), asProtoError(err)
	}
	return ans.Result, nil
}

// relockWorktree restores the worktree lock in a fresh bounded git-op after a
// failed worktree.remove that had already unlocked the worktree. If re-locking
// also fails, that error is appended to cause rather than silently dropped.
func relockWorktree(plan *GitInfo, cause error) error {
	if _, lerr := gitOpWithin(findGitOp(gitOpWorktreeLock), gitOpRequest{Git: plan}, rollBackDeadline); lerr != nil {
		return relockWorktreeError(cause, plan, lerr)
	}
	return cause
}

// lockWorktreeHere is worktree.lock, in the git operation's child.
func lockWorktreeHere(ctx context.Context, g *GitInfo) error {
	if g == nil || !g.CreatedBy || !exists(g.Worktree) {
		return nil
	}
	if _, err := gitRun(ctx, g.RepoRoot, "worktree", "lock", "--reason", brand.DisplayName+" worktree kept", g.Worktree); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "already locked") {
			return nil
		}
		return asUserError(err, "worktree", "Check the worktree on the host with git worktree list.")
	}
	return nil
}

func relockWorktreeError(cause error, g *GitInfo, lockErr error) error {
	pe := *asProtoError(cause)
	pe.Message += fmt.Sprintf("; could not re-lock %s: %v", g.Worktree, lockErr)
	if pe.Hint == "" {
		pe.Hint = "Check the worktree on the host with git worktree list."
	}
	return &pe
}

// keptWorktree says that the worktree g stays, because of err.
func keptWorktree(g *GitInfo, err error) string {
	return fmt.Sprintf("kept the worktree %s (branch %s): could not check it: %v", g.Worktree, g.Branch, err)
}

// removeWorktreeHere is worktree.remove, in the git operation's child. It
// returns what it did. A failure of git comes back as the error, with its
// code and hint, such as git_hooks, so that the client can show them.
func removeWorktreeHere(ctx context.Context, g *GitInfo) (string, error) {
	return removeWorktreeHereWithPlan(ctx, g, nil)
}

func removeWorktreeHereWithPlan(ctx context.Context, g *GitInfo, plan func(*GitInfo)) (string, error) {
	if g == nil || !g.CreatedBy {
		return "", nil
	}
	hint := "Check the worktree on the host with git status."
	dirty, err := gitRun(ctx, g.Worktree, "status", "--porcelain")
	if err != nil {
		return "", asUserError(err, "worktree", hint)
	}
	ahead, err := worktreeRevCount(ctx, g.Worktree, worktreeAheadArgs(g.BaseSHA, g.Branch, false)...)
	if err != nil {
		return "", asUserError(err, "worktree", hint)
	}
	if dirty != "" || ahead > 0 {
		msg := fmt.Sprintf("kept the worktree %s (branch %s): it has %s and %s", g.Worktree, g.Branch,
			plural(ahead, "new commit", "new commits"), plural(countLines(dirty), "changed file", "changed files"))
		return "", UserError("worktree_kept", msg, hint)
	}
	// Report the worktree before unlocking so the parent can re-lock it on a
	// fresh bounded deadline if removal fails or times out.
	if plan != nil {
		plan(g)
	}
	// Unlock only after deciding to remove so a kept worktree stays locked.
	_, _ = gitRun(ctx, g.RepoRoot, "worktree", "unlock", g.Worktree)
	if _, err := gitRun(ctx, g.RepoRoot, "worktree", "remove", g.Worktree); err != nil {
		cause := asUserError(err, "worktree", hint)
		if plan == nil {
			relockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollBackDeadline)
			lerr := lockWorktreeHere(relockCtx, g)
			cancel()
			if lerr != nil {
				return "", relockWorktreeError(cause, g, lerr)
			}
		}
		return "", cause
	}
	if _, err := gitRun(ctx, g.RepoRoot, "branch", "-D", g.Branch); err != nil {
		return fmt.Sprintf("removed the clean worktree, but could not remove branch %s: %v", g.Branch, err), nil
	}
	return "removed the clean worktree and its branch", nil
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(s, "\n") + 1
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func worktreeAheadArgs(baseSHA, branch string, excludeRemotes bool) []string {
	args := []string{"HEAD"}
	if branch != "" {
		args = append(args, branch)
	}
	args = append(args, "--not", baseSHA)
	if excludeRemotes {
		args = append(args, "--remotes")
	}
	return args
}

func worktreeRevCount(ctx context.Context, dir string, args ...string) (int, error) {
	out, err := gitRun(ctx, dir, append([]string{"rev-list", "--count"}, args...)...)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		return 0, fmt.Errorf("parse git rev-list count %q: %w", strings.TrimSpace(out), err)
	}
	return n, nil
}

func orphanLocalCommits(ctx context.Context, wt string) (int, error) {
	branch, err := gitRun(ctx, wt, "symbolic-ref", "--quiet", "--short", "HEAD")
	if err == nil && branch != "" {
		return worktreeRevCount(ctx, wt, branch, "--not", "--exclude=refs/heads/"+branch, "--branches")
	}
	if _, verr := gitRun(ctx, wt, "rev-parse", "--verify", "HEAD^{commit}"); verr != nil {
		return 0, verr
	}
	return worktreeRevCount(ctx, wt, "HEAD", "--not", "--branches")
}

// worktreeCheckArgs asks git-op worktree.unsaved to check one worktree for
// uncommitted changes or unpushed commits.
type worktreeCheckArgs struct {
	RepoRoot string `json:"repo_root,omitempty"`
	Worktree string `json:"worktree"`
	Branch   string `json:"branch,omitempty"`
	BaseSHA  string `json:"base_sha,omitempty"`
}

func checkWorktreeUnsaved(a *worktreeCheckArgs) (string, error) {
	ans, err := gitOp(gitOpWorktreeUnsaved, gitOpRequest{WorktreeCheck: a})
	if err != nil {
		return "", err
	}
	return ans.Result, nil
}

// checkWorktreeUnsavedHere runs inside git-op (hooks off, gitVersionGate
// passed). It returns a non-empty summary when a.Worktree has uncommitted
// changes or commits not pushed to any remote.
func checkWorktreeUnsavedHere(ctx context.Context, a *worktreeCheckArgs) (string, error) {
	if a == nil || a.Worktree == "" || !exists(a.Worktree) {
		return "", nil
	}
	if _, err := exec.LookPath("git"); err != nil {
		return "", UserError("no_git", "git is not installed on this host", "Install git on the host, or purge with --force.")
	}
	hint := "Check the worktree on the host with git status."
	dirty, err := gitRun(ctx, a.Worktree, "status", "--porcelain")
	if err != nil {
		return "", asUserError(err, "worktree", hint)
	}
	dirtyCount := countLines(dirty)

	unpushed, err := countWorktreeUnpushed(ctx, a)
	if err != nil {
		return "", asUserError(err, "worktree", hint)
	}

	var parts []string
	if dirtyCount > 0 {
		parts = append(parts, plural(dirtyCount, "changed file", "changed files"))
	}
	if unpushed > 0 {
		parts = append(parts, plural(unpushed, "unpushed commit", "unpushed commits"))
	}
	return strings.Join(parts, " and "), nil
}

func countWorktreeUnpushed(ctx context.Context, a *worktreeCheckArgs) (int, error) {
	if a.BaseSHA != "" {
		if n, err := worktreeRevCount(ctx, a.Worktree, worktreeAheadArgs(a.BaseSHA, a.Branch, true)...); err == nil {
			return n, nil
		}
		if a.Branch != "" {
			if n, err := worktreeRevCount(ctx, a.Worktree, "HEAD", "--not", a.BaseSHA, "--remotes"); err == nil {
				return n, nil
			}
		}
		return worktreeRevCount(ctx, a.Worktree, "HEAD", "--not", "--remotes")
	}
	remotes, err := gitRun(ctx, a.Worktree, "remote")
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(remotes) != "" {
		return worktreeRevCount(ctx, a.Worktree, "HEAD", "--not", "--remotes")
	}
	return orphanLocalCommits(ctx, a.Worktree)
}
