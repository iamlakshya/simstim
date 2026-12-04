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
