package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client/review"
)

// Git's well-known empty-tree hashes for SHA-1 and SHA-256 repositories, used
// when a pulled bundle has no common merge-base with local HEAD.
const (
	pullEmptyTreeSHA1      = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	pullEmptyTreeSHA256    = "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
	pullApplyOutputMaxSize = 1 << 20
)

func pullEmptyTreeHashFor(oid string) string {
	if len(oid) == 64 {
		return pullEmptyTreeSHA256
	}
	return pullEmptyTreeSHA1
}

func stageQuarantineNonce() string {
	var raw [4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(raw[:])
}

// PullDiffStat holds the laptop-computed diffstat of a staged or pulled bundle
// relative to the merge-base with local HEAD.
type PullDiffStat struct {
	Files      int
	Insertions int
	Deletions  int
}

// StagePullBundle fetches session s's git bundle into the local quarantine ref,
// computes its diffstat against the merge-base with HEAD, and runs the laptop
// flagged-file review without moving any local branch or touching the working
// tree (decision 0067). Pass the returned result to ApplyStagedPullBundle to
// update a branch or apply the diff to the working tree without a second fetch.
func StagePullBundle(ctx context.Context, h Host, s *Session, opt PullBundleOptions) (PullBundleResult, error) {
	t, err := HostTransport(ctx, h, true)
	if err != nil {
		return PullBundleResult{}, err
	}
	return StagePullBundleOn(ctx, t, h, s, opt)
}

// StagePullBundleOn runs StagePullBundle over an explicit Transport.
func StagePullBundleOn(ctx context.Context, t Transport, h Host, s *Session, opt PullBundleOptions) (PullBundleResult, error) {
	if err := validatePullApplyOptions(opt); err != nil {
		return PullBundleResult{}, err
	}
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = DefaultPullMaxBytes
	}
	if opt.LocalRepo == "" {
		opt.LocalRepo = "."
	}
	base, _ := localGitOut(ctx, opt.LocalRepo, "rev-parse", "--verify", "HEAD")

	hdr, tmpPath, into, srcRef, qTail, err := fetchValidatedPullBundle(ctx, t, h, s, opt, base)
	if err != nil {
		return PullBundleResult{}, err
	}
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()
	if hdr.Empty {
		return emptyPullResult(hdr, into), nil
	}
	return stageQuarantineAndReview(ctx, h, s, opt, base, hdr, tmpPath, into, srcRef, qTail)
}

func fetchValidatedPullBundle(ctx context.Context, t Transport, h Host, s *Session, opt PullBundleOptions, base string) (api.PullBundleHeader, string, string, string, string, error) {
	hdr, bundlePath, err := fetchBundleStream(ctx, t, h, s, api.PullBundleArgs{
		Base: base, MaxBytes: opt.MaxBytes, Repo: opt.Repo, IncludeDirty: opt.IncludeDirty,
	})
	if err != nil {
		return api.PullBundleHeader{}, "", "", "", "", err
	}
	cleanup := true
	defer func() {
		if cleanup && bundlePath != "" {
			_ = os.Remove(bundlePath)
		}
	}()
	into, _, _, err := validatePullHeader(ctx, opt, h, &hdr)
	if err != nil {
		return api.PullBundleHeader{}, "", "", "", "", err
	}
	if hdr.Empty {
		cleanup = false
		return hdr, bundlePath, into, "", "", nil
	}
	hdr, bundlePath, err = verifyOrRetryBundle(ctx, t, h, s, opt, hdr, bundlePath)
	if err != nil {
		return api.PullBundleHeader{}, "", "", "", "", err
	}
	into, srcRef, qTail, err := validatePullHeader(ctx, opt, h, &hdr)
	if err != nil {
		return api.PullBundleHeader{}, "", "", "", "", err
	}
	cleanup = false
	return hdr, bundlePath, into, srcRef, qTail, nil
}

func stageQuarantineAndReview(ctx context.Context, h Host, s *Session, opt PullBundleOptions, base string, hdr api.PullBundleHeader, tmpPath, into, srcRef, qTail string) (PullBundleResult, error) {
	qRef := fmt.Sprintf("refs/%s/sessions/%s/%s/%s-%s", brand.Name, h.Name, s.ID, qTail, stageQuarantineNonce())
	prevQSHAs := sessionQuarantineSHAs(ctx, opt.LocalRepo, h.Name, s.ID)

	refspec := "+" + srcRef + ":" + qRef
	if err := localGitRun(ctx, opt.LocalRepo,
		"-c", "transfer.fsckObjects=true",
		"-c", "fetch.fsckObjects=true",
		"fetch", "--no-tags", tmpPath, refspec,
	); err != nil {
		return PullBundleResult{}, &UserError{
			Msg:  "git fetch from bundle failed: " + CleanLine(err.Error()),
			Hint: "Check the repository on " + h.Name + ".",
			Code: "fetch_failed",
		}
	}

	qSHA, err := localGitOut(ctx, opt.LocalRepo, "rev-parse", "--verify", qRef)
	if err != nil {
		return PullBundleResult{}, fmt.Errorf("resolve %s: %w", qRef, err)
	}

	reviewBase := ""
	if base != "" {
		if mb, err := localGitOut(ctx, opt.LocalRepo, "merge-base", base, qSHA); err == nil && mb != "" {
			reviewBase = mb
		}
	}
	stat := computePullDiffStat(ctx, opt.LocalRepo, reviewBase, qSHA)
	rev, err := review.ReviewGitDiffWithOptions(ctx, opt.LocalRepo, reviewBase, qSHA, review.Options{
		Secrets: opt.Secrets,
	})
	if err != nil {
		return PullBundleResult{}, fmt.Errorf("review pulled changes: %w", err)
	}

	commitHead := hdr.CommitHead
	if commitHead == "" && !hdr.HasDirty {
		commitHead = qSHA
	}
	commits := computeLocalCommits(ctx, opt.LocalRepo, base, commitHead, qSHA, hdr.HasDirty, hdr.Commits)

	return PullBundleResult{
		Branch:             hdr.Repo.Branch,
		Into:               into,
		Head:               qSHA,
		CommitHead:         commitHead,
		QuarantineRef:      qRef,
		ReviewBase:         reviewBase,
		Dirty:              hdr.Repo.Dirty,
		Commits:            commits,
		HasDirty:           hdr.HasDirty,
		Stat:               stat,
		Review:             rev,
		prevQuarantineSHAs: prevQSHAs,
	}, nil
}

// ApplyStagedPullBundle enforces the review decision on a staged pull result
// and either applies its diff to the working tree (opt.Apply) or moves the
// local branch ref (opt.Into / staged.Into).
func ApplyStagedPullBundle(ctx context.Context, h Host, s *Session, staged PullBundleResult, opt PullBundleOptions) (PullBundleResult, error) {
	if err := validatePullApplyOptions(opt); err != nil {
		return PullBundleResult{}, err
	}
	if opt.LocalRepo == "" {
		opt.LocalRepo = "."
	}
	if staged.NothingNew {
		return staged, nil
	}
	targetCommit, err := resolveStagedCommit(staged)
	if err != nil {
		return PullBundleResult{}, err
	}
	if err := enforcePullReview(h, s, staged.ReviewBase, staged.QuarantineRef, staged.Review, opt); err != nil {
		return PullBundleResult{}, err
	}
	if opt.Apply {
		applied, err := applyPulledDiffToWorktree(ctx, opt.LocalRepo, staged.ReviewBase, targetCommit, staged.QuarantineRef, opt.MaxBytes)
		if err != nil {
			return PullBundleResult{}, err
		}
		staged.Into = ""
		staged.Applied = applied
		if !applied {
			staged.NothingNew = true
		}
		return staged, nil
	}
	into := opt.Into
	if into == "" {
		into = staged.Into
	}
	qSHA, ahead, err := applyPulledBranch(ctx, opt, h, s.ID, staged.Branch, into, targetCommit, staged.prevQuarantineSHAs)
	if err != nil {
		return PullBundleResult{}, err
	}
	staged.Into = into
	staged.Head = qSHA
	staged.Ahead = ahead
	return staged, nil
}

func resolveStagedCommit(staged PullBundleResult) (string, error) {
	if staged.Head != "" {
		if !isHexOID(staged.Head) {
			return "", fmt.Errorf("invalid staged commit %q", staged.Head)
		}
		return staged.Head, nil
	}
	if staged.QuarantineRef == "" {
		return "", errors.New("missing staged commit and quarantine ref")
	}
	return staged.QuarantineRef, nil
}

func validatePullApplyOptions(opt PullBundleOptions) error {
	if !opt.Apply {
		return nil
	}
	if opt.Into != "" {
		return &UserError{
			Msg:  "--apply and --into cannot be used together",
			Hint: "Drop --into to apply to the working tree, or drop --apply to update a branch.",
			Code: "usage",
			Kind: KindUsage,
		}
	}
	if opt.Force {
		return &UserError{
			Msg:  "--apply and --force cannot be used together",
			Hint: "Drop --force when applying to the working tree.",
			Code: "usage",
			Kind: KindUsage,
		}
	}
	return nil
}

func computePullDiffStat(ctx context.Context, repoDir, reviewBase, qSHA string) PullDiffStat {
	diffBase := reviewBase
	if diffBase == "" {
		diffBase = pullEmptyTreeHashFor(qSHA)
	}
	out, err := localGitRawOut(ctx, repoDir, "diff-tree", "-r", "-M", "--no-commit-id", "--numstat", "-z", diffBase, qSHA, "--")
	if err != nil || len(out) == 0 {
		return PullDiffStat{}
	}
	return parseDiffNumstatZ(out)
}

func parseDiffNumstatZ(raw []byte) PullDiffStat {
	var stat PullDiffStat
	parts := bytes.Split(raw, []byte{0})
	for i := 0; i < len(parts); i++ {
		if len(parts[i]) == 0 {
			continue
		}
		fields := bytes.SplitN(parts[i], []byte{'\t'}, 3)
		if len(fields) < 3 {
			continue
		}
		stat.Files++
		if n, err := strconv.Atoi(string(fields[0])); err == nil && n > 0 {
			stat.Insertions += n
		}
		if n, err := strconv.Atoi(string(fields[1])); err == nil && n > 0 {
			stat.Deletions += n
		}
		if len(fields[2]) == 0 {
			// Rename/copy entry in --numstat -z is followed by old and new paths.
			i += 2
		}
	}
	return stat
}

func computeLocalCommits(ctx context.Context, repoDir, base, commitHead, qRef string, hasDirty bool, fallback int) int {
	target := qRef
	if hasDirty {
		if isHexOID(commitHead) {
			target = commitHead
		} else if parent, err := localGitOut(ctx, repoDir, "rev-parse", "--verify", qRef+"^"); err == nil && parent != "" {
			target = parent
		} else {
			return 0
		}
	}
	var out string
	var err error
	if isHexOID(base) {
		out, err = localGitOut(ctx, repoDir, "rev-list", "--count", target, "^"+base, "--")
	} else {
		out, err = localGitOut(ctx, repoDir, "rev-list", "--count", target, "--")
	}
	if err != nil {
		return fallback
	}
	n, perr := strconv.Atoi(strings.TrimSpace(out))
	if perr != nil {
		return fallback
	}
	return n
}

func isHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func applyPulledDiffToWorktree(ctx context.Context, repoDir, reviewBase, targetCommit, displayRef string, maxPatchBytes int64) (bool, error) {
	inside, err := localGitOut(ctx, repoDir, "rev-parse", "--is-inside-work-tree")
	if err != nil || inside != "true" {
		return false, &UserError{
			Msg:  "cannot use --apply without a git working tree",
			Hint: "Run pull --apply inside a working tree, or omit --apply to update a branch.",
			Code: "no_worktree",
		}
	}
	repoRoot, err := localGitOut(ctx, repoDir, "rev-parse", "--show-toplevel")
	if err != nil || repoRoot == "" {
		repoRoot = repoDir
	}
	if existing := unmergedFiles(ctx, repoRoot); len(existing) > 0 {
		return false, &UserError{
			Msg:  "this working tree already has unresolved conflicts: " + strings.Join(existing, ", "),
			Hint: "Resolve the existing conflicts first, then run pull --apply again.",
			Code: "apply_conflict",
		}
	}

	diffBase := reviewBase
	if diffBase == "" {
		diffBase = pullEmptyTreeHashFor(targetCommit)
	}
	if displayRef == "" {
		displayRef = targetCommit
	}
	patchPath, patchSize, err := writeDiffPatchToTempFile(ctx, repoRoot, diffBase, targetCommit, displayRef, maxPatchBytes)
	if err != nil {
		return false, err
	}
	defer func() { _ = os.Remove(patchPath) }()
	if patchSize == 0 {
		return false, nil
	}
	if dirty := checkApplyUnstagedTouchedFiles(ctx, repoRoot, diffBase, targetCommit); len(dirty) > 0 {
		return false, buildApplyDirtyError(dirty)
	}
	patchFile, err := os.Open(patchPath)
	if err != nil {
		return false, fmt.Errorf("open temp patch: %w", err)
	}
	defer func() { _ = patchFile.Close() }()

	cmd := exec.CommandContext(ctx, "git",
		"-C", repoRoot,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "core.quotePath=false",
		"apply", "--3way", "--whitespace=nowarn",
	)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	cmd.Stdin = patchFile
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &stdout, max: pullApplyOutputMaxSize}
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: pullApplyOutputMaxSize}
	if err := cmd.Run(); err != nil {
		combined := stdout.String() + "\n" + stderr.String()
		if mismatch := parseGitApplyIndexMismatchPaths(combined); len(mismatch) > 0 {
			return false, buildApplyDirtyError(mismatch)
		}
		return false, buildApplyConflictError(ctx, repoRoot, displayRef, combined, err)
	}
	return true, nil
}

func writeDiffPatchToTempFile(ctx context.Context, repoRoot, diffBase, targetCommit, displayRef string, maxBytes int64) (string, int64, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultPullMaxBytes
	}
	cmd := exec.CommandContext(ctx, "git",
		"-C", repoRoot,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"diff-tree", "-r", "-p", "-M",
		"--binary", "--full-index",
		"--no-textconv", "--no-ext-diff", "--no-color",
		"--src-prefix=a/", "--dst-prefix=b/",
		diffBase, targetCommit, "--",
	)
	cmd.WaitDelay = 2 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", 0, fmt.Errorf("create diff pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: localGitMaxStderrBytes}
	if err := cmd.Start(); err != nil {
		return "", 0, &UserError{
			Msg:  "could not compute diff to apply: " + CleanLine(err.Error()),
			Hint: "Inspect the fetched changes with git diff " + ShellQuote(displayRef) + ".",
			Code: "apply_failed",
		}
	}
	tmp, err := os.CreateTemp("", brand.Name+"-apply-*.patch")
	if err != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return "", 0, fmt.Errorf("create temp patch: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	n, copyErr := io.Copy(tmp, io.LimitReader(stdout, maxBytes+1))
	closeErr := tmp.Close()
	if n > maxBytes {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return "", 0, &UserError{
			Msg:  fmt.Sprintf("the expanded diff to apply exceeded the %s limit", formatCopySize(maxBytes)),
			Hint: "Pull into a branch without --apply instead.",
			Code: "pull_too_big",
			Kind: KindRefused,
		}
	}
	waitErr := cmd.Wait()
	if copyErr != nil || closeErr != nil || waitErr != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			for _, e := range []error{waitErr, copyErr, closeErr} {
				if e != nil {
					detail = e.Error()
					break
				}
			}
		}
		return "", 0, &UserError{
			Msg:  "could not compute diff to apply: " + CleanLine(detail),
			Hint: "Inspect the fetched changes with git diff " + ShellQuote(displayRef) + ".",
			Code: "apply_failed",
		}
	}
	cleanup = false
	return tmpPath, n, nil
}
