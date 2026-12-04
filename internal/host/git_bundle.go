package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/gitbundle"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

// DefaultPullMaxBytes is the default cap for a git bundle created by pull
// (512 MiB, spec 6.10).
const DefaultPullMaxBytes int64 = api.DefaultPullMaxBytes

// pullBundleRequestLimit and pullBundleReadTimeout bound stdin JSON decoding in
// RunPullBundle. Tests may shorten them.
var (
	pullBundleRequestLimit int64 = 1 << 20
	pullBundleReadTimeout        = 30 * time.Second
)

// WalledPullBundleFunc streams a git bundle for a walled session strictly from
// inside its sandbox via the supervisor (isolation spec 6.10, 7.1). When nil,
// RunPullBundle fails closed on walled sessions and never runs git on the host
// in a sandbox-writable folder.
type WalledPullBundleFunc func(m *Manifest, req api.PullBundleArgs, out io.Writer) error

func hostBundleDir() string {
	// Store bundle/index staging files under StateDir (disk-backed) rather than
	// RuntimeDir (often RAM-backed tmpfs under /run/user/<uid>).
	return filepath.Join(paths.StateDir(), "bundles")
}

func hostBundleOps() gitbundle.Ops {
	return gitbundle.Ops{
		Run: gitRunEnvCode,
		NewTempIndex: func() (string, func(), error) {
			tmpDir := hostBundleDir()
			if err := paths.EnsurePrivateDir(tmpDir); err != nil {
				return "", nil, err
			}
			tmpIdx := filepath.Join(tmpDir, "idx-"+gitbundle.RandHex8())
			_ = os.Remove(tmpIdx)
			return tmpIdx, func() { _ = os.Remove(tmpIdx) }, nil
		},
	}
}

type bundleCreateArgs struct {
	Dir          string `json:"dir"`
	Branch       string `json:"branch"`
	Base         string `json:"base,omitempty"`
	OutPath      string `json:"out_path,omitempty"`
	Full         bool   `json:"full,omitempty"`
	MaxBytes     int64  `json:"max_bytes,omitempty"`
	IncludeDirty bool   `json:"include_dirty,omitempty"`
	ProbeOnly    bool   `json:"probe_only,omitempty"`
}

type bundleCreateResult struct {
	Path       string `json:"path,omitempty"`
	Head       string `json:"head,omitempty"`
	CommitHead string `json:"commit_head,omitempty"`
	BundleRef  string `json:"bundle_ref,omitempty"`
	Commits    int    `json:"commits,omitempty"`
	HasDirty   bool   `json:"has_dirty,omitempty"`
	Full       bool   `json:"full,omitempty"`
	Size       int64  `json:"size,omitempty"`
	Empty      bool   `json:"empty,omitempty"`
}

// bundleCreate runs inside git-op (with gitSafe: hooks and fsmonitor off, git
// 2.54 version gate, systemd scope and timeout) to pack branch (plus optional
// uncommitted snapshot when IncludeDirty is set) into a temporary git bundle.
func bundleCreate(ctx context.Context, a *bundleCreateArgs) (*bundleCreateResult, error) {
	if a == nil || a.Dir == "" || (!a.IncludeDirty && a.Branch == "") {
		return nil, UserError("bad_request", "bundle.create needs dir and branch", "Update the client.")
	}
	if a.Base != "" && !api.IsValidGitOID(a.Base) {
		return nil, UserError("bad_request", "invalid base commit ID", "Update the client.")
	}
	if _, err := exec.LookPath("git"); err != nil {
		return nil, UserError("no_git", "git is not installed on this host", "Install git on the host.")
	}
	if err := gitVersionGate(ctx); err != nil {
		return nil, err
	}
	if a.IncludeDirty {
		return bundleCreateWithDirty(ctx, a)
	}
	if _, err := gitRun(ctx, a.Dir, "check-ref-format", "--branch", a.Branch); err != nil {
		return nil, UserError("bad_request", "invalid branch name", "Check the branch in the session.")
	}
	ref := "refs/heads/" + a.Branch
	head, err := gitRun(ctx, a.Dir, "rev-parse", "--verify", ref)
	if err != nil {
		return nil, asUserError(err, "git", "Check the branch in the session.")
	}
	ops := hostBundleOps()
	commits, isAnc, err := gitbundle.CommitsAhead(ctx, ops, a.Dir, a.Base, head)
	if err != nil {
		return nil, asUserError(err, "git", "Check the repository on the host with git status.")
	}
	if a.ProbeOnly {
		empty := a.Base != "" && (a.Base == head || (isAnc && commits == 0))
		return &bundleCreateResult{Head: head, CommitHead: head, Commits: commits, Empty: empty}, nil
	}
	full := a.Full || a.Base == "" || !isAnc
	if !full && (a.Base == head || commits == 0) {
		return &bundleCreateResult{Head: head, CommitHead: head, Empty: true}, nil
	}
	return writeHostBundleFile(ctx, a.Dir, a.OutPath, ref, "", head, head, a.Base, commits, false, full, a.MaxBytes)
}

func resolveDirtyHead(ctx context.Context, dir string) (head string, unborn bool, err error) {
	head, code, headErr := gitRunEnvCode(ctx, dir, nil, "rev-parse", "--verify", "--quiet", "HEAD")
	if headErr == nil {
		return head, false, nil
	}
	var pe *proto.Error
	if code == 1 && ctx.Err() == nil && !errors.As(headErr, &pe) {
		return "", true, nil
	}
	return "", false, asUserError(headErr, "git", "Check the repository on the host with git status.")
}

func tryBundleCleanBranch(ctx context.Context, a *bundleCreateArgs, head string, commits int, isAnc bool) (*bundleCreateResult, bool, error) {
	if a.Branch == "" || a.Branch == "HEAD" {
		return nil, false, nil
	}
	if _, err := gitRun(ctx, a.Dir, "check-ref-format", "--branch", a.Branch); err != nil {
		return nil, false, UserError("bad_request", "invalid branch name", "Check the branch in the session.")
	}
	branchRef := "refs/heads/" + a.Branch
	branchOID, code, berr := gitRunEnvCode(ctx, a.Dir, nil, "rev-parse", "--verify", "--quiet", branchRef)
	if berr != nil {
		var pe *proto.Error
		if code == 1 && ctx.Err() == nil && !errors.As(berr, &pe) {
			return nil, false, nil
		}
		return nil, false, asUserError(berr, "git", "Check the repository on the host with git status.")
	}
	if branchOID != head {
		return nil, false, nil
	}
	full := a.Full || a.Base == "" || !isAnc
	res, err := writeHostBundleFile(ctx, a.Dir, a.OutPath, branchRef, "", head, head, a.Base, commits, false, full, a.MaxBytes)
	return res, true, err
}

func probeDirtyBundle(ctx context.Context, a *bundleCreateArgs, head string, unborn bool, commits int, isAnc bool) (*bundleCreateResult, error) {
	statusOut, err := gitRun(ctx, a.Dir, "status", "--porcelain")
	if err != nil {
		return nil, asUserError(err, "git", "Check the repository on the host with git status.")
	}
	hasDirty := strings.TrimSpace(statusOut) != ""
	empty := (!hasDirty) && (unborn || (a.Base != "" && (a.Base == head || (isAnc && commits == 0))))
	return &bundleCreateResult{
		Head:       head,
		CommitHead: head,
		Commits:    commits,
		HasDirty:   hasDirty,
		Empty:      empty,
	}, nil
}

func bundleCreateWithDirty(ctx context.Context, a *bundleCreateArgs) (*bundleCreateResult, error) {
	ops := hostBundleOps()
	head, unborn, err := resolveDirtyHead(ctx, a.Dir)
	if err != nil {
		return nil, err
	}
	var (
		commits int
		isAnc   bool
	)
	if !unborn {
		commits, isAnc, err = gitbundle.CommitsAhead(ctx, ops, a.Dir, a.Base, head)
		if err != nil {
			return nil, asUserError(err, "git", "Check the repository on the host with git status.")
		}
	}
	if a.ProbeOnly {
		return probeDirtyBundle(ctx, a, head, unborn, commits, isAnc)
	}

	targetOID, hasDirty, err := gitbundle.SnapshotDirtyTree(ctx, ops, a.Dir, head, unborn)
	if err != nil {
		return nil, asUserError(err, "git", "Check the repository on the host with git status.")
	}
	if targetOID == "" || (!hasDirty && !a.Full && a.Base != "" && (a.Base == head || (isAnc && commits == 0))) {
		return &bundleCreateResult{Head: head, CommitHead: head, Empty: true}, nil
	}
	if !hasDirty && !unborn {
		if res, ok, berr := tryBundleCleanBranch(ctx, a, head, commits, isAnc); ok || berr != nil {
			return res, berr
		}
	}

	snapRef, cleanup, err := gitbundle.CreateSnapshotRef(ctx, ops, a.Dir, targetOID)
	if err != nil {
		return nil, asUserError(err, "git", "Check the repository on the host with git status.")
	}
	full := a.Full || a.Base == "" || unborn || !isAnc
	res, writeErr := writeHostBundleFile(ctx, a.Dir, a.OutPath, snapRef, snapRef, targetOID, head, a.Base, commits, hasDirty, full, a.MaxBytes)
	if cleanErr := cleanup(); cleanErr != nil {
		if res != nil && res.Path != "" {
			_ = os.Remove(res.Path)
		}
		if writeErr != nil {
			pe := asUserError(writeErr, "git", "Check the repository on the host with git status.")
			cp := *pe
			cp.Message = cp.Message + " (" + cleanErr.Error() + ")"
			return nil, &cp
		}
		return nil, UserError("git", cleanErr.Error(), "Remove the leftover temporary snapshot ref with git update-ref -d.")
	}
	return res, writeErr
}

func openHostBundleFile(outPath string) (*os.File, error) {
	tmpDir := hostBundleDir()
	if err := paths.EnsurePrivateDir(tmpDir); err != nil {
		return nil, err
	}
	if outPath != "" {
		cleanDir := filepath.Clean(tmpDir)
		cleanOut := filepath.Clean(outPath)
		if filepath.Dir(cleanOut) != cleanDir || !strings.HasPrefix(filepath.Base(cleanOut), "pull-") {
			return nil, UserError("bad_request", "invalid bundle staging path", "Update the host helper.")
		}
		root, err := os.OpenRoot(cleanDir)
		if err != nil {
			return nil, fmt.Errorf("open bundle staging dir: %w", err)
		}
		defer root.Close()
		f, err := root.OpenFile(filepath.Base(cleanOut), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open bundle file: %w", err)
		}
		return f, nil
	}
	f, err := os.CreateTemp(tmpDir, "pull-*.bundle")
	if err != nil {
		return nil, fmt.Errorf("create bundle file: %w", err)
	}
	return f, nil
}

func writeHostBundleFile(ctx context.Context, dir, outPath, ref, bundleRef, head, commitHead, base string, commits int, hasDirty, full bool, maxBytes int64) (*bundleCreateResult, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultPullMaxBytes
	}
	f, err := openHostBundleFile(outPath)
	if err != nil {
		return nil, err
	}
	tmpPath := outPath
	if tmpPath == "" {
		tmpPath = f.Name()
	}
	keep := false
	defer func() {
		_ = f.Close()
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()

	gctx, gcancel := context.WithCancel(ctx)
	defer gcancel()
	lw := &gitbundle.LimitedCancelWriter{
		W:         f,
		Limit:     maxBytes,
		OnExceed:  gcancel,
		ExceedErr: gitbundle.ErrTooBig,
	}
	args := []string{"bundle", "create", "-", ref}
	if !full {
		args = append(args, "^"+base)
	}
	if err := gitStreamEnv(gctx, dir, nil, lw, args...); err != nil {
		if lw.IsExceeded() {
			return nil, UserError("pull_too_big",
				fmt.Sprintf("the git bundle is above the %s limit", formatBytes(maxBytes)),
				"Push the branch to a shared remote, or raise the pull limit.")
		}
		return nil, asUserError(err, "git", "Check the repository on the host with git status.")
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("close bundle file: %w", err)
	}
	size := lw.BytesWritten()
	keep = true
	return &bundleCreateResult{
		Path:       tmpPath,
		Head:       head,
		CommitHead: commitHead,
		BundleRef:  bundleRef,
		Commits:    commits,
		HasDirty:   hasDirty,
		Full:       full,
		Size:       size,
	}, nil
}

// RunPullBundle streams a git bundle of session id's repository to out after a
// one-line JSON PullBundleHeader. Both repo.info and bundle.create run through
// git-op so hooks, fsmonitor and timeouts follow spec 19.3. For walled
// sessions, walledPull streams strictly from inside the sandbox; nil fails
// closed without touching the sandbox workspace from the host.
func RunPullBundle(id string, in io.Reader, out io.Writer, walledPull WalledPullBundleFunc) error {
	if err := CheckCaller(); err != nil {
		return err
	}
	writeErr := func(err error) error {
		pe := asProtoError(err)
		hdr := api.PullBundleHeader{
			Error: &struct {
				Code    string `json:"code"`
				Message string `json:"message"`
				Hint    string `json:"hint,omitempty"`
			}{Code: pe.Code, Message: pe.Message, Hint: pe.Hint},
		}
		b, _ := json.Marshal(hdr)
		_, _ = out.Write(append(b, '\n'))
		return nil
	}
	if !validID(id) {
		return writeErr(UserError("not_found", "no session "+id, "List sessions to find its ID."))
	}
	m, err := LoadManifest(id)
	if err != nil {
		return writeErr(UserError("not_found", "no session "+id, "List sessions to find its ID."))
	}
	var req api.PullBundleArgs
	if err := decodeBoundedJSON(in, pullBundleRequestLimit, pullBundleReadTimeout, &req); err != nil && !errors.Is(err, io.EOF) {
		return writeErr(UserError("bad_request", "pull-bundle could not read its request: "+err.Error(), "Update the client."))
	}
	if isWalled(m) {
		if walledPull == nil {
			return writeErr(UserError("forbidden", "cannot run host git in a walled session", "Update the host helper so walled pulls run through the supervisor."))
		}
		return walledPull(m, req, out)
	}
	repoDir, err := resolvePullRepoDir(m, req.Repo)
	if err != nil {
		return writeErr(err)
	}
	infoAns, err := gitOp(gitOpRepoInfo, gitOpRequest{RepoInfoArgs: api.RepoInfoArgs{Dir: repoDir, Changes: true}})
	if err != nil {
		return writeErr(err)
	}
	if infoAns.Repo == nil {
		return writeErr(UserError("git", "could not inspect the repository", gitOpHint))
	}
	if infoAns.Repo.Branch == "HEAD" && !req.IncludeDirty {
		return writeErr(UserError("detached_head", m.Name+" has no branch checked out (a detached HEAD)", "Create a branch in the session, then pull again."))
	}
	// Allocate the staging bundle path in the parent so cleanup runs even if
	// the git-op child fails before delivering its JSON answer.
	var stagedPath string
	if !req.ProbeOnly {
		tmpDir := hostBundleDir()
		if err := paths.EnsurePrivateDir(tmpDir); err != nil {
			return writeErr(err)
		}
		sf, err := os.CreateTemp(tmpDir, "pull-*.bundle")
		if err != nil {
			return writeErr(fmt.Errorf("create bundle staging file: %w", err))
		}
		stagedPath = sf.Name()
		_ = sf.Close()
		defer os.Remove(stagedPath)
	}
	bAns, err := gitOp(gitOpBundleCreate, gitOpRequest{
		Bundle: &bundleCreateArgs{
			Dir:          infoAns.Repo.Root,
			Branch:       infoAns.Repo.Branch,
			Base:         req.Base,
			OutPath:      stagedPath,
			Full:         req.Full,
			MaxBytes:     req.MaxBytes,
			IncludeDirty: req.IncludeDirty,
			ProbeOnly:    req.ProbeOnly,
		},
	})
	if err != nil {
		return writeErr(err)
	}
	if bAns.Bundle == nil {
		return writeErr(UserError("git", "bundle creation returned no result", gitOpHint))
	}
	if bAns.Bundle.Path != "" && bAns.Bundle.Path != stagedPath {
		defer os.Remove(bAns.Bundle.Path)
	}
	hdr := api.PullBundleHeader{
		Repo:       infoAns.Repo,
		Head:       bAns.Bundle.Head,
		CommitHead: bAns.Bundle.CommitHead,
		BundleRef:  bAns.Bundle.BundleRef,
		Commits:    bAns.Bundle.Commits,
		HasDirty:   bAns.Bundle.HasDirty,
		Full:       bAns.Bundle.Full,
		Size:       bAns.Bundle.Size,
		Empty:      bAns.Bundle.Empty,
	}
	b, err := json.Marshal(hdr)
	if err != nil {
		return fmt.Errorf("encode pull-bundle header: %w", err)
	}
	if _, err := out.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("write pull-bundle header: %w", err)
	}
	if hdr.Empty || req.ProbeOnly || bAns.Bundle.Path == "" {
		return nil
	}
	f, err := os.Open(bAns.Bundle.Path)
	if err != nil {
		return fmt.Errorf("open bundle file: %w", err)
	}
	defer f.Close()
	if _, err := io.Copy(out, io.LimitReader(f, hdr.Size)); err != nil {
		return fmt.Errorf("stream bundle file: %w", err)
	}
	return nil
}

func formatBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return strconv.FormatInt(n, 10) + " bytes"
	}
}
