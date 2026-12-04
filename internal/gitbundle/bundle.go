// Package gitbundle holds the shared git pull-bundle inspection, temporary-index
// dirty-tree snapshot, snapshot-ref management, and bounded streaming logic used
// by both the host helper (unwalled sessions) and guest init (walled sessions).
package gitbundle

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// ErrTooBig is returned by LimitedCancelWriter when a git bundle exceeds its
// configured byte ceiling.
var ErrTooBig = errors.New("git bundle exceeded size limit")

// ErrInvalidBranch reports that `git check-ref-format --branch` rejected a branch name.
var ErrInvalidBranch = errors.New("invalid branch name")

// HeadState classifies a repository's HEAD for pull bundle operations.
type HeadState struct {
	Head   string
	Unborn bool
}

// PlanRequest describes the inputs for planning a pull bundle target ref.
type PlanRequest struct {
	Dir          string
	Branch       string
	Base         string
	Head         string
	Unborn       bool
	Detached     bool
	IncludeDirty bool
	KnownClean   bool
	Full         bool
}

// Plan describes the git ref and metadata to pack into a pull bundle.
type Plan struct {
	Ref        string
	BundleRef  string
	Head       string
	CommitHead string
	Commits    int
	HasDirty   bool
	Full       bool
	Empty      bool
	Cleanup    func() error
}

// CheckBranchName validates branch as a literal branch ref via
// `git check-ref-format refs/heads/<branch>`. A clean exit status 1 with an
// active context returns ErrInvalidBranch; all other git failures (hook
// refusals, timeouts, corrupt configs) are returned verbatim.
func CheckBranchName(ctx context.Context, ops Ops, dir, branch string) error {
	if branch == "" || branch == "HEAD" || branch == "@" || strings.HasPrefix(branch, "-") {
		return ErrInvalidBranch
	}
	_, code, err := ops.Run(ctx, dir, nil, "check-ref-format", "refs/heads/"+branch)
	if err == nil {
		return nil
	}
	if code == 1 && ctx.Err() == nil {
		return ErrInvalidBranch
	}
	return err
}

// ResolveHead resolves HEAD in dir. A clean exit status 1 with an active
// context from `git rev-parse --verify --quiet HEAD` classifies the repository
// as unborn; exit 128, hook refusals, and cancellation are returned as errors.
func ResolveHead(ctx context.Context, ops Ops, dir string) (HeadState, error) {
	head, code, err := ops.Run(ctx, dir, nil, "rev-parse", "--verify", "--quiet", "HEAD")
	if err == nil {
		return HeadState{Head: head}, nil
	}
	if code == 1 && ctx.Err() == nil {
		return HeadState{Unborn: true}, nil
	}
	return HeadState{}, err
}

// ResolveBranchHead resolves refs/heads/<branch> in dir after validating the
// branch name. A clean exit status 1 with an active context reports exists=false
// with a nil error; all other failures are returned.
func ResolveBranchHead(ctx context.Context, ops Ops, dir, branch string) (oid string, exists bool, err error) {
	if err := CheckBranchName(ctx, ops, dir, branch); err != nil {
		return "", false, err
	}
	oid, code, err := ops.Run(ctx, dir, nil, "rev-parse", "--verify", "--quiet", "refs/heads/"+branch)
	if err == nil {
		return oid, true, nil
	}
	if code == 1 && ctx.Err() == nil {
		return "", false, nil
	}
	return "", false, err
}

// ProbeEmpty reports whether a pull bundle probe has nothing new to transfer.
func ProbeEmpty(base, head string, unborn, isAncestor bool, commits int, hasDirty bool) bool {
	if hasDirty {
		return false
	}
	if unborn {
		return true
	}
	return base != "" && (base == head || (isAncestor && commits == 0))
}

// PlanTarget computes commits ahead, snapshots any dirty tree when requested,
// selects either refs/heads/<branch> (for a clean branch matching HEAD) or a
// temporary snapshot ref, and reports whether the bundle is empty or full.
func PlanTarget(ctx context.Context, ops Ops, req PlanRequest) (Plan, error) {
	var (
		commits int
		isAnc   bool
		err     error
	)
	if !req.Unborn {
		commits, isAnc, err = CommitsAhead(ctx, ops, req.Dir, req.Base, req.Head)
		if err != nil {
			return Plan{}, err
		}
	}
	if !req.IncludeDirty || (!req.Unborn && !req.Detached && req.KnownClean) {
		full := req.Full || req.Base == "" || !isAnc
		empty := !full && (req.Base == req.Head || commits == 0)
		return Plan{
			Ref:        "refs/heads/" + req.Branch,
			Head:       req.Head,
			CommitHead: req.Head,
			Commits:    commits,
			Full:       full,
			Empty:      empty,
		}, nil
	}

	targetOID, hasDirty, err := SnapshotDirtyTree(ctx, ops, req.Dir, req.Head, req.Unborn)
	if err != nil {
		return Plan{}, err
	}
	if targetOID == "" || (!hasDirty && !req.Full && req.Base != "" && (req.Base == req.Head || (isAnc && commits == 0))) {
		return Plan{
			Head:       req.Head,
			CommitHead: req.Head,
			Commits:    0,
			Empty:      true,
		}, nil
	}
	if !hasDirty && !req.Unborn && !req.Detached && req.Branch != "" && req.Branch != "HEAD" {
		branchOID, ok, berr := ResolveBranchHead(ctx, ops, req.Dir, req.Branch)
		if berr != nil {
			return Plan{}, berr
		}
		if ok && branchOID == req.Head {
			full := req.Full || req.Base == "" || !isAnc
			return Plan{
				Ref:        "refs/heads/" + req.Branch,
				Head:       req.Head,
				CommitHead: req.Head,
				Commits:    commits,
				Full:       full,
			}, nil
		}
	}

	snapRef, cleanup, err := CreateSnapshotRef(ctx, ops, req.Dir, targetOID)
	if err != nil {
		return Plan{}, err
	}
	full := req.Full || req.Base == "" || req.Unborn || !isAnc
	return Plan{
		Ref:        snapRef,
		BundleRef:  snapRef,
		Head:       targetOID,
		CommitHead: req.Head,
		Commits:    commits,
		HasDirty:   hasDirty,
		Full:       full,
		Cleanup:    cleanup,
	}, nil
}

// Ops injects the caller's git execution boundary (host git-op vs guest
// managed git) and temporary index creation so host and guest share one
// pull-bundle algorithm.
type Ops struct {
	// Run executes git in dir with optional extraEnv ("K=V" entries) and
	// returns trimmed stdout, the git exit status (0 on success, -1 when not
	// an exit code), and any error.
	Run func(ctx context.Context, dir string, extraEnv []string, args ...string) (out string, code int, err error)
	// NewTempIndex creates a private temporary index path (file must not yet
	// exist so git creates a fresh index) and returns its path and cleanup fn.
	NewTempIndex func() (path string, cleanup func(), err error)
}

// LimitedCancelWriter writes at most Limit bytes to W, invoking OnExceed and
// returning ExceedErr as soon as an additional byte would cross Limit.
type LimitedCancelWriter struct {
	W         io.Writer
	Limit     int64
	OnExceed  func()
	ExceedErr error

	mu       sync.Mutex
	written  int64
	exceeded bool
}

func (w *LimitedCancelWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	if w.exceeded {
		w.mu.Unlock()
		return 0, w.exceedErr()
	}
	if w.written+int64(len(p)) > w.Limit {
		w.exceeded = true
		onExceed := w.OnExceed
		w.mu.Unlock()
		if onExceed != nil {
			onExceed()
		}
		return 0, w.exceedErr()
	}
	w.mu.Unlock()

	n, err := w.W.Write(p)
	w.mu.Lock()
	w.written += int64(n)
	w.mu.Unlock()
	if err != nil {
		return n, fmt.Errorf("write bounded output: %w", err)
	}
	return n, nil
}

func (w *LimitedCancelWriter) exceedErr() error {
	if w.ExceedErr != nil {
		return w.ExceedErr
	}
	return ErrTooBig
}

// IsExceeded reports whether writing crossed Limit.
func (w *LimitedCancelWriter) IsExceeded() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.exceeded
}

// BytesWritten returns the total number of bytes written to W.
func (w *LimitedCancelWriter) BytesWritten() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.written
}

// CommitsAhead counts commits reachable from head (or base..head when base is
// an ancestor of head) and reports whether base is an ancestor of head.
// Exit code 1 from `git rev-parse --verify --quiet <base>^{commit}` (when the
// laptop's base commit does not exist in dir) or from `git merge-base
// --is-ancestor` is treated as a negative ancestry result; all other git
// failures are returned as errors.
func CommitsAhead(ctx context.Context, ops Ops, dir, base, head string) (commits int, isAncestor bool, err error) {
	if head == "" {
		return 0, false, nil
	}
	if base == "" {
		n, err := revListCount(ctx, ops, dir, head)
		return n, false, err
	}
	if base == head {
		return 0, true, nil
	}
	if _, code, vErr := ops.Run(ctx, dir, nil, "rev-parse", "--verify", "--quiet", base+"^{commit}"); vErr != nil {
		if code != 1 {
			return 0, false, vErr
		}
		n, cerr := revListCount(ctx, ops, dir, head)
		return n, false, cerr
	}
	_, code, mErr := ops.Run(ctx, dir, nil, "merge-base", "--is-ancestor", base, head)
	if mErr != nil {
		if code != 1 {
			return 0, false, mErr
		}
		n, cerr := revListCount(ctx, ops, dir, head)
		return n, false, cerr
	}
	n, cerr := revListCount(ctx, ops, dir, base+".."+head)
	return n, true, cerr
}

func revListCount(ctx context.Context, ops Ops, dir, revRange string) (int, error) {
	cnt, _, err := ops.Run(ctx, dir, nil, "rev-list", "--count", revRange)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(cnt))
	if err != nil {
		return 0, fmt.Errorf("parse git rev-list count %q: %w", strings.TrimSpace(cnt), err)
	}
	return n, nil
}

// SnapshotDirtyTree stages tracked edits, deletions and non-ignored untracked
// files into a private temporary index (never modifying .git/index, HEAD or
// the working tree) and creates a dangling snapshot commit when the resulting
// tree differs from HEAD^{tree}.
func SnapshotDirtyTree(ctx context.Context, ops Ops, dir, head string, unborn bool) (oid string, hasDirty bool, err error) {
	tmpIdx, cleanup, err := ops.NewTempIndex()
	if err != nil {
		return "", false, err
	}
	if cleanup != nil {
		defer cleanup()
	}

	idxEnv := []string{"GIT_INDEX_FILE=" + tmpIdx}
	if !unborn {
		if _, _, err := ops.Run(ctx, dir, idxEnv, "read-tree", "HEAD"); err != nil {
			return "", false, err
		}
	}
	if _, _, err := ops.Run(ctx, dir, idxEnv, "add", "-A"); err != nil {
		return "", false, err
	}
	treeOID, _, err := ops.Run(ctx, dir, idxEnv, "write-tree")
	if err != nil {
		return "", false, err
	}
	if unborn {
		if api.IsEmptyTreeOID(treeOID) {
			return "", false, nil
		}
		snap, err := CommitSnapshotTree(ctx, ops, dir, treeOID, "")
		return snap, true, err
	}
	headTree, _, err := ops.Run(ctx, dir, nil, "rev-parse", "--verify", "HEAD^{tree}")
	if err != nil {
		return "", false, err
	}
	if treeOID == headTree {
		return head, false, nil
	}
	snap, err := CommitSnapshotTree(ctx, ops, dir, treeOID, head)
	return snap, true, err
}

// CommitSnapshotTree records treeOID (optionally parented on parentOID) as a
// dangling snapshot commit using the repository's configured identity or a
// fallback session identity.
func CommitSnapshotTree(ctx context.Context, ops Ops, dir, treeOID, parentOID string) (string, error) {
	name, _, _ := ops.Run(ctx, dir, nil, "config", "user.name")
	if name == "" {
		name = brand.DisplayName
	}
	email, _, _ := ops.Run(ctx, dir, nil, "config", "user.email")
	if email == "" {
		email = "session@localhost"
	}
	cenv := []string{
		"GIT_AUTHOR_NAME=" + name,
		"GIT_AUTHOR_EMAIL=" + email,
		"GIT_COMMITTER_NAME=" + name,
		"GIT_COMMITTER_EMAIL=" + email,
	}
	args := []string{"commit-tree", treeOID}
	if parentOID != "" {
		args = append(args, "-p", parentOID)
	}
	args = append(args, "-m", "Uncommitted session changes")
	oid, _, err := ops.Run(ctx, dir, cenv, args...)
	return oid, err
}

// CreateSnapshotRef points a temporary private ref at targetOID and returns a
// cleanup function that deletes the ref using an uncancelled 5-second timeout
// and reports any deletion error naming the ref.
func CreateSnapshotRef(ctx context.Context, ops Ops, dir, targetOID string) (ref string, cleanup func() error, err error) {
	snapRef := "refs/" + brand.Name + "/pull-snap-" + RandHex8()
	if _, _, err := ops.Run(ctx, dir, nil, "update-ref", snapRef, targetOID); err != nil {
		return "", nil, err
	}
	cleanup = func() error {
		cctx, ccancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer ccancel()
		out, _, derr := ops.Run(cctx, dir, nil, "update-ref", "-d", snapRef)
		if derr != nil {
			detail := strings.TrimSpace(out)
			if detail != "" {
				return fmt.Errorf("remove temporary snapshot ref %s: %w (%s)", snapRef, derr, detail)
			}
			return fmt.Errorf("remove temporary snapshot ref %s: %w", snapRef, derr)
		}
		return nil
	}
	return snapRef, cleanup, nil
}

// RandHex8 returns 8 random bytes encoded as 16 lowercase hex characters.
func RandHex8() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
