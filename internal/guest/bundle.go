package guest

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/gitbundle"
	"github.com/iamlakshya/simstim/internal/link"
)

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
	cleanup    func() error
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

	workDir, env, err := r.bundleContext(hdr)
	if err != nil {
		writeBundleErr(st, "not_found", err.Error(), "Check the session ID with ls and try again.")
		return
	}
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
	cleaned := false
	runCleanup := func() error {
		if cleaned || target.cleanup == nil {
			return nil
		}
		cleaned = true
		return target.cleanup()
	}
	defer func() {
		if cerr := runCleanup(); cerr != nil {
			_, _ = fmt.Fprintf(os.Stderr, "wall-init: cleanup snapshot ref %s: %v\n", target.bundleRef, cerr)
		}
	}()
	if target.empty {
		if cerr := runCleanup(); cerr != nil {
			writeBundleErr(st, "git", cerr.Error(), "Remove the leftover temporary snapshot ref with git update-ref -d.")
			return
		}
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

	r.packAndStreamBundle(bctx, st, state.repo, env, hdr.Base, target, maxBytes, runCleanup)
}

func (r *runner) bundleContext(hdr BundleHeader) (workDir string, env []string, err error) {
	sessDir, sessEnv, err := r.sessionContext(hdr.Session)
	if err != nil {
		return "", nil, err
	}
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
	return workDir, env, nil
}

func (r *runner) inspectGuestRepo(ctx context.Context, workDir string, env []string, allowDetached bool) (state guestRepoState, code, msg, hint string) {
	root, err := r.runManagedGit(ctx, workDir, env, "rev-parse", "--show-toplevel")
	if err != nil {
		return state, "not_a_repo", workDir + " is not in a git repository", "Start the session in a repository or a worktree to pull its work."
	}
	dirty, err := r.countDirtyFiles(ctx, root, env)
	if err != nil {
		return state, "git", err.Error(), "Check the repository in the session with git status."
	}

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

func (r *runner) countDirtyFiles(ctx context.Context, root string, env []string) (int, error) {
	var counter dirtyLineCounter
	if err := r.runManagedGitStream(ctx, root, env, &counter, "status", "--porcelain"); err != nil {
		return 0, err
	}
	return counter.count(), nil
}

func (r *runner) bundleOps(env []string) gitbundle.Ops {
	return gitbundle.Ops{
		Run: func(ctx context.Context, dir string, extraEnv []string, args ...string) (string, int, error) {
			return r.runManagedGitCode(ctx, dir, mergeEnvSlices(env, extraEnv), args...)
		},
		NewTempIndex: func() (string, func(), error) {
			tmpDir, err := os.MkdirTemp(r.runDir, "pull-idx-*")
			if err != nil {
				return "", nil, fmt.Errorf("create temp git index dir: %w", err)
			}
			cleanup := func() { _ = os.RemoveAll(tmpDir) }
			if r.opts.MicroVM {
				if err := chownMicroVMDir(tmpDir, GuestAgentUID, GuestAgentGID, 0o700); err != nil {
					cleanup()
					return "", nil, fmt.Errorf("prepare temp git index dir: %w", err)
				}
			}
			return filepath.Join(tmpDir, "index"), cleanup, nil
		},
	}
}

func (r *runner) writeBundleProbe(ctx context.Context, st *link.Stream, state guestRepoState, env []string, hdr BundleHeader) {
	ops := r.bundleOps(env)
	commits, isAnc, err := gitbundle.CommitsAhead(ctx, ops, state.repo.Root, hdr.Base, state.head)
	if err != nil {
		writeBundleErr(st, "git", err.Error(), "Check the repository in the session with git status.")
		return
	}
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
	ops := r.bundleOps(env)
	commits, isAnc, err := gitbundle.CommitsAhead(ctx, ops, state.repo.Root, hdr.Base, state.head)
	if err != nil {
		return guestBundleTarget{}, err
	}
	if !hdr.IncludeDirty || (!state.unborn && !state.detached && state.repo.Dirty == 0) {
		full := hdr.Full || hdr.Base == "" || !isAnc
		empty := !full && (hdr.Base == state.head || commits == 0)
		return guestBundleTarget{
			ref:        "refs/heads/" + state.repo.Branch,
			head:       state.head,
			commitHead: state.head,
			commits:    commits,
			full:       full,
			empty:      empty,
		}, nil
	}

	targetOID, hasDirty, err := gitbundle.SnapshotDirtyTree(ctx, ops, state.repo.Root, state.head, state.unborn)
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

	snapRef, cleanup, err := gitbundle.CreateSnapshotRef(ctx, ops, state.repo.Root, targetOID)
	if err != nil {
		return guestBundleTarget{}, err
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

func (r *runner) packAndStreamBundle(ctx context.Context, st *link.Stream, repo *api.RepoInfo, env []string, base string, target guestBundleTarget, maxBytes int64, cleanupRef func() error) {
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

	lw := &gitbundle.LimitedCancelWriter{
		W:         f,
		Limit:     maxBytes,
		OnExceed:  gcancel,
		ExceedErr: errBundleTooBig,
	}
	args := []string{"bundle", "create", "-", target.ref}
	if !target.full {
		args = append(args, "^"+base)
	}
	if err := r.runManagedGitStream(gctx, repo.Root, env, lw, args...); err != nil {
		cleanErr := cleanupRef()
		if lw.IsExceeded() {
			msg := fmt.Sprintf("the git bundle is above the %s limit", formatBundleBytes(maxBytes))
			if cleanErr != nil {
				msg += " (" + cleanErr.Error() + ")"
			}
			writeBundleErr(st, "pull_too_big", msg,
				"Push the branch to a shared remote, or raise sandbox.pull_max in config.toml.")
			return
		}
		msg := err.Error()
		if cleanErr != nil {
			msg += " (" + cleanErr.Error() + ")"
		}
		writeBundleErr(st, "git", msg, "Check the repository in the session with git status.")
		return
	}
	if cerr := cleanupRef(); cerr != nil {
		writeBundleErr(st, "git", cerr.Error(), "Remove the leftover temporary snapshot ref with git update-ref -d.")
		return
	}
	size := lw.BytesWritten()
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
