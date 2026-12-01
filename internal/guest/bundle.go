package guest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/link"
)

const emptyTreeOID = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

// bundleTimeout caps an entire pull bundle stream; overridable in tests.
var bundleTimeout = 2 * time.Minute

type guestRepoState struct {
	repo     *api.RepoInfo
	head     string
	detached bool
	unborn   bool
}

type guestBundleTarget struct {
	ref        string
	bundleRef  string
	head       string
	commitHead string
	commits    int
	hasDirty   bool
	full       bool
	empty      bool
	cleanup    func()
}

// serveBundle packs the session's current branch (and optionally uncommitted
// changes as a temporary snapshot commit when IncludeDirty is set) as a git
// bundle strictly inside the sandbox over a link.KindBundle stream (isolation
// spec 6.10, 7.1, decision 0061). The host never runs git inside the
// sandbox-writable workspace.
func (r *runner) serveBundle(ctx context.Context, st *link.Stream) {
	defer st.Close()
	var hdr BundleHeader
	if err := st.Header(&hdr); err != nil {
		writeBundleErr(st, "bad_request", "bundle stream had an invalid header", "Update the host helper.")
		return
	}
	if hdr.Dir != "" && hdr.Dir != "out" {
		writeBundleErr(st, "bad_request", "unsupported bundle direction "+hdr.Dir, "Update the host helper.")
		return
	}
	if hdr.Base != "" && !api.IsValidGitOID(hdr.Base) {
		writeBundleErr(st, "bad_request", "invalid base commit ID", "Update the client.")
		return
	}

	workDir, env := r.bundleContext(hdr)
	if _, err := findGuestGit(); err != nil {
		writeBundleErr(st, "no_git", "git is not installed in the sandbox", "Install git in the sandbox image or on the host.")
		return
	}

	bctx, cancel := context.WithTimeout(ctx, bundleTimeout)
	defer cancel()
	if dl, ok := bctx.Deadline(); ok {
		_ = st.SetWriteDeadline(dl)
	}
	stop := context.AfterFunc(bctx, func() {
		_ = st.SetWriteDeadline(time.Now())
		_ = st.Close()
	})
	defer stop()

	state, errCode, errMsg, errHint := r.inspectGuestRepo(bctx, workDir, env, hdr.IncludeDirty)
	if errCode != "" {
		writeBundleErr(st, errCode, errMsg, errHint)
		return
	}

	maxBytes := hdr.MaxBytes
	if maxBytes <= 0 {
		maxBytes = api.DefaultPullMaxBytes
	}

	if hdr.ProbeOnly {
		r.writeBundleProbe(bctx, st, state, env, hdr)
		return
	}

	target, err := r.prepareBundleTarget(bctx, state, env, hdr)
	if err != nil {
		writeBundleErr(st, "git", err.Error(), "Check the repository in the session with git status.")
		return
	}
	if target.cleanup != nil {
		defer target.cleanup()
	}
	if target.empty {
		writeBundleHeader(st, api.PullBundleHeader{
			Repo:       state.repo,
			Head:       target.head,
			CommitHead: target.commitHead,
			Commits:    target.commits,
			HasDirty:   target.hasDirty,
			Empty:      true,
		})
		return
	}

	r.packAndStreamBundle(bctx, st, state.repo, env, hdr.Base, target, maxBytes)
}

func (r *runner) bundleContext(hdr BundleHeader) (workDir string, env []string) {
	sessDir, sessEnv := r.sessionContext(hdr.Session)
	workDir = hdr.WorkDir
	if workDir == "" {
		workDir = sessDir
	}
	if workDir == "" {
		workDir, _ = os.Getwd()
	}
	if len(sessEnv) > 0 {
		env = sessEnv
	} else {
		env = os.Environ()
	}
	env = withEnvVar(env, "GIT_TERMINAL_PROMPT", "0")
	return workDir, env
}

func (r *runner) inspectGuestRepo(ctx context.Context, workDir string, env []string, allowDetached bool) (state guestRepoState, code, msg, hint string) {
	root, err := r.runManagedGit(ctx, workDir, env, "rev-parse", "--show-toplevel")
	if err != nil {
		return state, "not_a_repo", workDir + " is not in a git repository", "Start the session in a repository or a worktree to pull its work."
	}
	dirty := r.countDirtyFiles(ctx, root, env)

	head, headErr := r.runManagedGit(ctx, root, env, "rev-parse", "--verify", "HEAD")
	if headErr != nil {
		if !allowDetached {
			return state, "git", headErr.Error(), "Check the repository in the session with git status."
		}
		branch, _ := r.runManagedGit(ctx, root, env, "symbolic-ref", "--quiet", "--short", "HEAD")
		if branch == "" {
			branch = "HEAD"
		}
		return guestRepoState{
			repo:   &api.RepoInfo{Root: root, Main: root, Branch: branch, Dirty: dirty},
			unborn: true,
		}, "", "", ""
	}

	branch, err := r.runManagedGit(ctx, root, env, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return state, "git", err.Error(), "Check the repository in the session with git status."
	}
	if branch == "HEAD" {
		if !allowDetached {
			return state, "detached_head", "the session has no branch checked out (a detached HEAD)", "Create a branch in the session, then pull again."
		}
		return guestRepoState{
			repo:     &api.RepoInfo{Root: root, Main: root, Branch: "HEAD", Dirty: dirty},
			head:     head,
			detached: true,
		}, "", "", ""
	}
	if _, err := r.runManagedGit(ctx, root, env, "check-ref-format", "--branch", branch); err != nil {
		return state, "bad_request", "invalid branch name", "Check the branch in the session."
	}
	return guestRepoState{
		repo: &api.RepoInfo{Root: root, Main: root, Branch: branch, Dirty: dirty},
		head: head,
	}, "", "", ""
}

func (r *runner) countDirtyFiles(ctx context.Context, root string, env []string) int {
	var counter dirtyLineCounter
	if err := r.runManagedGitStream(ctx, root, env, &counter, "status", "--porcelain"); err != nil {
		return 0
	}
	return counter.count()
}

func (r *runner) countCommitsAhead(ctx context.Context, root string, env []string, base, head string) (commits int, isAncestor bool) {
	if head == "" {
		return 0, false
	}
	if base == "" {
		cnt, err := r.runManagedGit(ctx, root, env, "rev-list", "--count", head)
		if err != nil {
			return 0, false
		}
		n, _ := strconv.Atoi(strings.TrimSpace(cnt))
		return n, false
	}
	if base == head {
		return 0, true
	}
	if _, err := r.runManagedGit(ctx, root, env, "merge-base", "--is-ancestor", base, head); err != nil {
		cnt, cerr := r.runManagedGit(ctx, root, env, "rev-list", "--count", head)
		if cerr != nil {
			return 0, false
		}
		n, _ := strconv.Atoi(strings.TrimSpace(cnt))
		return n, false
	}
	cnt, err := r.runManagedGit(ctx, root, env, "rev-list", "--count", base+".."+head)
	if err != nil {
		return 0, true
	}
	n, _ := strconv.Atoi(strings.TrimSpace(cnt))
	return n, true
}

func (r *runner) writeBundleProbe(ctx context.Context, st *link.Stream, state guestRepoState, env []string, hdr BundleHeader) {
	commits, isAnc := r.countCommitsAhead(ctx, state.repo.Root, env, hdr.Base, state.head)
	hasDirty := hdr.IncludeDirty && state.repo.Dirty > 0
	empty := false
	switch {
	case state.unborn:
		empty = !hasDirty
	case hdr.Base != "" && (hdr.Base == state.head || (isAnc && commits == 0)):
		empty = !hasDirty
	}
	writeBundleHeader(st, api.PullBundleHeader{
		Repo:       state.repo,
		Head:       state.head,
		CommitHead: state.head,
		Commits:    commits,
		HasDirty:   hasDirty,
		Empty:      empty,
	})
}

func (r *runner) prepareBundleTarget(ctx context.Context, state guestRepoState, env []string, hdr BundleHeader) (guestBundleTarget, error) {
	commits, isAnc := r.countCommitsAhead(ctx, state.repo.Root, env, hdr.Base, state.head)
	if !hdr.IncludeDirty || (!state.unborn && !state.detached && state.repo.Dirty == 0) {
		full, empty := r.resolveBundleMode(ctx, state.repo.Root, env, "refs/heads/"+state.repo.Branch, hdr.Base, state.head, hdr.Full)
		return guestBundleTarget{
			ref:        "refs/heads/" + state.repo.Branch,
			head:       state.head,
			commitHead: state.head,
			commits:    commits,
			full:       full,
			empty:      empty,
		}, nil
	}

	targetOID, hasDirty, err := r.snapshotDirtyTree(ctx, state, env)
	if err != nil {
		return guestBundleTarget{}, err
	}
	if targetOID == "" {
		return guestBundleTarget{commitHead: state.head, empty: true}, nil
	}
	if !hasDirty && !hdr.Full && hdr.Base != "" && (hdr.Base == state.head || (isAnc && commits == 0)) {
		return guestBundleTarget{
			head:       state.head,
			commitHead: state.head,
			commits:    0,
			empty:      true,
		}, nil
	}

	snapRef := "refs/" + brand.Name + "/pull-snap-" + randomHex8()
	if _, err := r.runManagedGit(ctx, state.repo.Root, env, "update-ref", snapRef, targetOID); err != nil {
		return guestBundleTarget{}, err
	}
	cleanup := func() {
		cctx, ccancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer ccancel()
		_, _ = r.runManagedGit(cctx, state.repo.Root, env, "update-ref", "-d", snapRef)
	}
	full := hdr.Full || hdr.Base == "" || state.unborn || !isAnc
	return guestBundleTarget{
		ref:        snapRef,
		bundleRef:  snapRef,
		head:       targetOID,
		commitHead: state.head,
		commits:    commits,
		hasDirty:   hasDirty,
		full:       full,
		cleanup:    cleanup,
	}, nil
}

// snapshotDirtyTree stages tracked edits, deletions and non-ignored untracked
// files into a private temporary index (never modifying .git/index, HEAD or
// the working tree) and creates a dangling snapshot commit when the resulting
// tree differs from HEAD^{tree}.
func (r *runner) snapshotDirtyTree(ctx context.Context, state guestRepoState, env []string) (oid string, hasDirty bool, err error) {
	tmpDir, err := os.MkdirTemp(r.runDir, "pull-idx-*")
	if err != nil {
		return "", false, fmt.Errorf("create temp git index dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	if r.opts.MicroVM {
		if err := chownMicroVMDir(tmpDir, GuestAgentUID, GuestAgentGID, 0o700); err != nil {
			return "", false, fmt.Errorf("prepare temp git index dir: %w", err)
		}
	}
	tmpIdx := filepath.Join(tmpDir, "index")

	idxEnv := withEnvVar(env, "GIT_INDEX_FILE", tmpIdx)
	if !state.unborn {
		if _, err := r.runManagedGit(ctx, state.repo.Root, idxEnv, "read-tree", "HEAD"); err != nil {
			return "", false, err
		}
	}
	if _, err := r.runManagedGit(ctx, state.repo.Root, idxEnv, "add", "-A"); err != nil {
		return "", false, err
	}
	treeOID, err := r.runManagedGit(ctx, state.repo.Root, idxEnv, "write-tree")
	if err != nil {
		return "", false, err
	}
	if state.unborn {
		if treeOID == emptyTreeOID {
			return "", false, nil
		}
		snap, err := r.commitSnapshotTree(ctx, state.repo.Root, env, treeOID, "")
		return snap, true, err
	}
	headTree, err := r.runManagedGit(ctx, state.repo.Root, env, "rev-parse", "--verify", "HEAD^{tree}")
	if err != nil {
		return "", false, err
	}
	if treeOID == headTree {
		return state.head, false, nil
	}
	snap, err := r.commitSnapshotTree(ctx, state.repo.Root, env, treeOID, state.head)
	return snap, true, err
}

func (r *runner) commitSnapshotTree(ctx context.Context, root string, env []string, treeOID, parentOID string) (string, error) {
	name, _ := r.runManagedGit(ctx, root, env, "config", "user.name")
	if name == "" {
		name = brand.DisplayName
	}
	email, _ := r.runManagedGit(ctx, root, env, "config", "user.email")
	if email == "" {
		email = "session@localhost"
	}
	cenv := withEnvVar(env, "GIT_AUTHOR_NAME", name)
	cenv = withEnvVar(cenv, "GIT_AUTHOR_EMAIL", email)
	cenv = withEnvVar(cenv, "GIT_COMMITTER_NAME", name)
	cenv = withEnvVar(cenv, "GIT_COMMITTER_EMAIL", email)

	args := []string{"commit-tree", treeOID}
	if parentOID != "" {
		args = append(args, "-p", parentOID)
	}
	args = append(args, "-m", "Uncommitted session changes")
	return r.runManagedGit(ctx, root, cenv, args...)
}

func randomHex8() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (r *runner) resolveBundleMode(ctx context.Context, root string, env []string, ref, base, head string, reqFull bool) (full, empty bool) {
	full = reqFull || base == ""
	if full {
		return true, false
	}
	if base == head {
		return false, true
	}
	if _, err := r.runManagedGit(ctx, root, env, "merge-base", "--is-ancestor", base, ref); err == nil {
		if cnt, cerr := r.runManagedGit(ctx, root, env, "rev-list", "--count", base+".."+ref); cerr == nil && strings.TrimSpace(cnt) == "0" {
			return false, true
		}
		return false, false
	}
	return true, false
}

func (r *runner) packAndStreamBundle(ctx context.Context, st *link.Stream, repo *api.RepoInfo, env []string, base string, target guestBundleTarget, maxBytes int64) {
	f, err := os.CreateTemp(r.runDir, "pull-*.bundle")
	if err != nil {
		writeBundleErr(st, "write", "could not create bundle file: "+err.Error(), "Check disk space in the sandbox.")
		return
	}
	tmpPath := f.Name()
	defer func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}()

	gctx, gcancel := context.WithCancel(ctx)
	defer gcancel()

	lw := &limitedCancelWriter{
		w:         f,
		limit:     maxBytes,
		onExceed:  gcancel,
		exceedErr: errBundleTooBig,
	}
	args := []string{"bundle", "create", "-", target.ref}
	if !target.full {
		args = append(args, "^"+base)
	}
	if err := r.runManagedGitStream(gctx, repo.Root, env, lw, args...); err != nil {
		if lw.isExceeded() {
			writeBundleErr(st, "pull_too_big",
				fmt.Sprintf("the git bundle is above the %s limit", formatBundleBytes(maxBytes)),
				"Push the branch to a shared remote, or raise sandbox.pull_max in config.toml.")
			return
		}
		writeBundleErr(st, "git", err.Error(), "Check the repository in the session with git status.")
		return
	}
	size := lw.bytesWritten()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		writeBundleErr(st, "read", "could not rewind bundle file: "+err.Error(), "Try pulling again.")
		return
	}

	if !writeBundleHeader(st, api.PullBundleHeader{
		Repo:       repo,
		Head:       target.head,
		CommitHead: target.commitHead,
		BundleRef:  target.bundleRef,
		Commits:    target.commits,
		HasDirty:   target.hasDirty,
		Full:       target.full,
		Size:       size,
	}) {
		return
	}
	_, _ = io.Copy(st, io.LimitReader(f, size))
}
