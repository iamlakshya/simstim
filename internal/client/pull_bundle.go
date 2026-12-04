package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client/review"
	"github.com/iamlakshya/simstim/internal/proto"
)

// DefaultPullMaxBytes caps a git bundle fetched by pull (512 MiB, spec 6.10).
const DefaultPullMaxBytes int64 = 512 << 20

const pullHeaderMaxBytes = 64 << 10

var errPullHeaderTooLarge = errors.New("pull-bundle header exceeded size limit")

// PullBundleOptions controls PullBundle.
type PullBundleOptions struct {
	LocalRepo                  string
	Into                       string
	Repo                       string
	Force                      bool
	Apply                      bool
	AllowForceIfLastQuarantine bool
	IncludeDirty               bool
	AllowFlagged               bool
	MaxBytes                   int64
	Secrets                    map[string]string
	ConfirmFlagged             func(res review.Result) (bool, error)
}

// PullBundleResult reports what PullBundle fetched and updated.
type PullBundleResult struct {
	Branch        string
	Into          string
	Head          string
	CommitHead    string
	QuarantineRef string
	ReviewBase    string
	Dirty         int
	Commits       int
	HasDirty      bool
	Ahead         string
	NothingNew    bool
	Applied       bool
	Stat          PullDiffStat
	Review        review.Result

	prevQuarantineSHAs map[string]bool
}

// PullBundle brings session s's checked-out branch on host h into the local git
// repository using a git bundle streamed over the host's Transport, verified
// with `git bundle verify`, fetched into a quarantine ref with fsck enabled and
// no tags, reviewed against flags.toml, and only then applied to `Into` or, when
// opt.Apply is set, to the working tree via a three-way merge (spec 6.10,
// decisions 0061 and 0067).
func PullBundle(ctx context.Context, h Host, s *Session, opt PullBundleOptions) (PullBundleResult, error) {
	t, err := HostTransport(ctx, h, true)
	if err != nil {
		return PullBundleResult{}, err
	}
	return PullBundleOn(ctx, t, h, s, opt)
}

// PullBundleOn runs PullBundle over an explicit Transport (used directly by
// tests and by PullBundle).
func PullBundleOn(ctx context.Context, t Transport, h Host, s *Session, opt PullBundleOptions) (PullBundleResult, error) {
	staged, err := StagePullBundleOn(ctx, t, h, s, opt)
	if err != nil || staged.NothingNew {
		return staged, err
	}
	return ApplyStagedPullBundle(ctx, h, s, staged, opt)
}

func emptyPullResult(hdr api.PullBundleHeader, into string) PullBundleResult {
	return PullBundleResult{
		Branch:     hdr.Repo.Branch,
		Into:       into,
		Head:       hdr.Head,
		CommitHead: hdr.CommitHead,
		Dirty:      hdr.Repo.Dirty,
		Commits:    hdr.Commits,
		HasDirty:   hdr.HasDirty,
		NothingNew: true,
	}
}

func validatePullHeader(ctx context.Context, opt PullBundleOptions, h Host, hdr *api.PullBundleHeader) (into, srcRef, qTail string, err error) {
	if hdr.Repo == nil {
		return "", "", "", &UserError{
			Msg:  "could not read repository details from " + h.Name,
			Hint: brand.Name + " host add " + h.Name + " (updates the helper)",
			Code: "protocol",
		}
	}
	if hdr.BundleRef != "" {
		if !isValidBundleRef(hdr.BundleRef) {
			return "", "", "", &UserError{
				Msg:  fmt.Sprintf("invalid bundle ref %q", CleanLine(hdr.BundleRef)),
				Hint: "Check the repository on " + h.Name + ".",
				Code: "protocol",
			}
		}
		srcRef = hdr.BundleRef
		if hdr.Repo.Branch != "" && hdr.Repo.Branch != "HEAD" {
			if err := validateGitBranchName(ctx, opt.LocalRepo, hdr.Repo.Branch, "protocol", "Check the branch name on "+h.Name+"."); err == nil {
				qTail = hdr.Repo.Branch
			}
		}
		if qTail == "" {
			qTail = "head"
		}
	} else {
		if err := validateGitBranchName(ctx, opt.LocalRepo, hdr.Repo.Branch, "protocol", "Check the branch name on "+h.Name+"."); err != nil {
			return "", "", "", err
		}
		srcRef = "refs/heads/" + hdr.Repo.Branch
		qTail = hdr.Repo.Branch
	}

	if opt.Apply {
		return "", srcRef, qTail, nil
	}

	into = opt.Into
	if into == "" {
		if hdr.Repo.Branch == "" || hdr.Repo.Branch == "HEAD" {
			return "", "", "", &UserError{
				Msg:  "the session has no branch checked out (a detached HEAD)",
				Hint: "Pull into a named branch with --into.",
				Code: "detached_head",
			}
		}
		into = hdr.Repo.Branch
	} else if err := validateGitBranchName(ctx, opt.LocalRepo, into, "bad_branch", "Pass a valid git branch name with --into."); err != nil {
		return "", "", "", err
	}
	if err := checkBranchNotCheckedOut(ctx, opt.LocalRepo, into); err != nil {
		return "", "", "", err
	}
	return into, srcRef, qTail, nil
}

func isValidBundleRef(ref string) bool {
	if !strings.HasPrefix(ref, "refs/") || len(ref) > 256 {
		return false
	}
	return !strings.Contains(ref, "..") && !strings.ContainsAny(ref, " \t\r\n\x00~^:?*[\\")
}

func validateGitBranchName(ctx context.Context, repoDir, name, code, hint string) error {
	kind := KindUsage
	if code == "protocol" {
		kind = KindFailed
	}
	if name == "" || strings.HasPrefix(name, "-") || strings.ContainsAny(name, ":\x00") || strings.ContainsFunc(name, unicode.IsControl) {
		return &UserError{
			Msg:  fmt.Sprintf("invalid branch name %q", CleanLine(name)),
			Hint: hint,
			Code: code,
			Kind: kind,
		}
	}
	if err := localGitRun(ctx, repoDir, "check-ref-format", "--branch", name); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &UserError{
			Msg:  fmt.Sprintf("invalid branch name %q", CleanLine(name)),
			Hint: hint,
			Code: code,
			Kind: kind,
		}
	}
	return nil
}

func verifyOrRetryBundle(ctx context.Context, t Transport, h Host, s *Session, opt PullBundleOptions, hdr api.PullBundleHeader, tmpPath string) (api.PullBundleHeader, string, error) {
	if err := localGitRun(ctx, opt.LocalRepo, "bundle", "verify", tmpPath); err == nil {
		return hdr, tmpPath, nil
	} else if ctx.Err() != nil {
		return hdr, tmpPath, ctx.Err()
	} else if hdr.Full {
		return hdr, tmpPath, &UserError{
			Msg:  "git bundle verify failed: " + CleanLine(err.Error()),
			Hint: "Run the pull again, or inspect the repository on " + h.Name + ".",
			Code: "bundle_invalid",
		}
	}
	_ = os.Remove(tmpPath)
	hdr, newPath, err := fetchBundleStream(ctx, t, h, s, api.PullBundleArgs{
		Full:         true,
		MaxBytes:     opt.MaxBytes,
		Repo:         opt.Repo,
		IncludeDirty: opt.IncludeDirty,
	})
	if err != nil {
		return api.PullBundleHeader{}, "", err
	}
	if hdr.Repo == nil || hdr.Empty {
		return hdr, newPath, nil
	}
	if newPath == "" {
		return hdr, "", &UserError{
			Msg:  "git bundle verify failed: empty bundle path",
			Hint: "Run the pull again, or inspect the repository on " + h.Name + ".",
			Code: "bundle_invalid",
		}
	}
	if err := localGitRun(ctx, opt.LocalRepo, "bundle", "verify", newPath); err != nil {
		if ctx.Err() != nil {
			return hdr, newPath, ctx.Err()
		}
		return hdr, newPath, &UserError{
			Msg:  "git bundle verify failed: " + CleanLine(err.Error()),
			Hint: "Run the pull again, or inspect the repository on " + h.Name + ".",
			Code: "bundle_invalid",
		}
	}
	return hdr, newPath, nil
}

func enforcePullReview(h Host, s *Session, reviewBase, qRef string, rev review.Result, opt PullBundleOptions) error {
	if hard, ok := rev.HardBlocked(); ok {
		return &UserError{
			Msg:  fmt.Sprintf("refused %s: %s", CleanPath(hard.Path), hard.Detail),
			Hint: "Fix the file in the session before pulling.",
			Code: "pull_flagged",
			Kind: KindRefused,
		}
	}
	if rev.Flagged() && !opt.AllowFlagged {
		approved, cerr := confirmPullFlagged(rev, opt)
		if cerr != nil {
			return cerr
		}
		if !approved {
			diffCmd := "git diff " + ShellQuote(qRef)
			if reviewBase != "" {
				diffCmd = "git diff " + ShellQuote(reviewBase) + " " + ShellQuote(qRef)
			}
			extra := ""
			if opt.IncludeDirty {
				extra += " --include-dirty"
			}
			if opt.Apply {
				extra += " --apply"
			}
			return &UserError{
				Msg:  "the pull holds flagged files: " + CleanLine(rev.Summary()),
				Hint: fmt.Sprintf("Run %s to inspect, then %s pull %s%s --allow-flagged.", diffCmd, brand.Name, CommandTarget(h.Name, s.ID), extra),
				Code: "pull_flagged",
				Kind: KindRefused,
			}
		}
	}
	return nil
}

func confirmPullFlagged(rev review.Result, opt PullBundleOptions) (bool, error) {
	if opt.ConfirmFlagged == nil {
		return false, nil
	}
	return opt.ConfirmFlagged(rev)
}

func applyPulledBranch(ctx context.Context, opt PullBundleOptions, h Host, sessionID, remoteBranch, into, targetCommit string, prevQSHAs map[string]bool) (qSHA, ahead string, err error) {
	if err := validateGitBranchName(ctx, opt.LocalRepo, into, "bad_branch", "Pass a valid git branch name with --into."); err != nil {
		return "", "", err
	}
	if err := checkBranchNotCheckedOut(ctx, opt.LocalRepo, into); err != nil {
		return "", "", err
	}
	qSHA, err = localGitOut(ctx, opt.LocalRepo, "rev-parse", "--verify", targetCommit+"^{commit}")
	if err != nil {
		return "", "", fmt.Errorf("resolve %s: %w", targetCommit, err)
	}
	targetRef := "refs/heads/" + into
	expectedOld := strings.Repeat("0", len(qSHA))
	if oldSHA, err := localGitOut(ctx, opt.LocalRepo, "rev-parse", "--verify", targetRef); err == nil && oldSHA != "" {
		expectedOld = oldSHA
		allowReplace := opt.Force || (opt.AllowForceIfLastQuarantine && prevQSHAs[oldSHA])
		if !allowReplace {
			if err := localGitRun(ctx, opt.LocalRepo, "merge-base", "--is-ancestor", oldSHA, qSHA); err != nil {
				if ctx.Err() != nil {
					return "", "", ctx.Err()
				}
				return "", "", &UserError{
					Msg:  fmt.Sprintf("%s here has commits that %s on %s does not", CleanLine(into), CleanLine(remoteBranch), h.Name),
					Hint: "Pull into another branch with --into, or replace it with --force.",
					Code: "branch_diverged",
				}
			}
		}
	}
	if err := localGitRun(ctx, opt.LocalRepo, "update-ref", targetRef, qSHA, expectedOld); err != nil {
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		detail := CleanLine(err.Error())
		if strings.Contains(detail, "is at") || strings.Contains(detail, "expected") || strings.Contains(detail, "cannot lock ref") {
			return "", "", &UserError{
				Msg:  fmt.Sprintf("local branch %s changed while pulling: %s", CleanLine(into), detail),
				Hint: "Run the pull again, or pull into another branch with --into.",
				Code: "branch_diverged",
			}
		}
		return "", "", &UserError{
			Msg:  "could not update local branch " + CleanLine(into) + ": " + detail,
			Hint: "Pull into another branch with --into.",
			Code: "fetch_failed",
		}
	}
	if h.Name != "" && sessionID != "" {
		pulledRef := fmt.Sprintf("refs/%s/pulled/%s/%s/%s", brand.Name, h.Name, sessionID, into)
		_ = localGitRun(ctx, opt.LocalRepo, "update-ref", pulledRef, qSHA)
	}
	ahead, _ = localGitOut(ctx, opt.LocalRepo, "rev-list", "--count", targetRef, "^HEAD", "--")
	return qSHA, ahead, nil
}

func readLimitedLine(br *bufio.Reader, maxBytes int, tooLargeErr error, label string) ([]byte, error) {
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(line)+len(chunk) > maxBytes {
			return nil, tooLargeErr
		}
		line = append(line, chunk...)
		if err == nil {
			return line, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return nil, fmt.Errorf("%s: %w", label, err)
	}
}

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	return readLimitedLine(br, maxBytes, errPullHeaderTooLarge, "read bundle header")
}

func fetchBundleStream(ctx context.Context, t Transport, h Host, s *Session, args api.PullBundleArgs) (api.PullBundleHeader, string, error) {
	remote := RemoteHelper(storeFromContext(ctx).HelperVersion()) + " pull-bundle " + ShellQuote(s.ID)
	proc, err := t.Start(ctx, remote)
	if err != nil {
		return api.PullBundleHeader{}, "", err
	}
	waited := false
	defer func() {
		if !waited {
			proc.Kill()
			_ = proc.Wait()
		}
	}()

	reqBytes, _ := json.Marshal(args)
	if _, err := proc.Stdin().Write(append(reqBytes, '\n')); err != nil {
		return api.PullBundleHeader{}, "", fmt.Errorf("send pull-bundle request: %w", err)
	}
	_ = proc.Stdin().Close()

	br := bufio.NewReaderSize(proc.Stdout(), 64<<10)
	line, err := readBoundedLine(br, pullHeaderMaxBytes)
	if err != nil {
		if ctx.Err() != nil {
			return api.PullBundleHeader{}, "", ctx.Err()
		}
		if errors.Is(err, errPullHeaderTooLarge) {
			return api.PullBundleHeader{}, "", &UserError{
				Msg:  fmt.Sprintf("pull answer header from %s exceeded the %s limit", h.Name, formatCopySize(pullHeaderMaxBytes)),
				Hint: brand.Name + " host add " + ShellWord(h.Name) + " (updates the helper)",
				Code: "protocol",
			}
		}
		msg := tailStderr(proc.Stderr())
		if msg != "" {
			return api.PullBundleHeader{}, "", &UserError{
				Msg:  fmt.Sprintf("could not pull bundle from %s: %s", h.Name, CleanLine(msg)),
				Hint: brand.Name + " host doctor " + ShellWord(h.Name),
				Code: "ssh_failed",
			}
		}
		return api.PullBundleHeader{}, "", fmt.Errorf("read pull-bundle header: %w", err)
	}
	var hdr api.PullBundleHeader
	if err := json.Unmarshal(line, &hdr); err != nil {
		return api.PullBundleHeader{}, "", &UserError{
			Msg:  fmt.Sprintf("could not read pull answer from %s: %+q", h.Name, CleanLine(strings.TrimSpace(string(line)))),
			Hint: brand.Name + " host add " + ShellWord(h.Name) + " (updates the helper)",
			Code: "protocol",
		}
	}
	if hdr.Error != nil {
		return api.PullBundleHeader{}, "", pullBundleHostError(h, s.Cwd, hdr.Error.Code, hdr.Error.Message, hdr.Error.Hint)
	}
	if hdr.Empty || args.ProbeOnly {
		return hdr, "", nil
	}
	if hdr.Size < 0 || hdr.Size > args.MaxBytes {
		return api.PullBundleHeader{}, "", &UserError{
			Msg:  fmt.Sprintf("the git bundle from %s is %s, above the %s limit", h.Name, formatCopySize(hdr.Size), formatCopySize(args.MaxBytes)),
			Hint: "Push the branch to a shared remote instead.",
			Code: "pull_too_big",
			Kind: KindRefused,
		}
	}
	tmp, err := os.CreateTemp("", brand.Name+"-pull-*.bundle")
	if err != nil {
		return api.PullBundleHeader{}, "", fmt.Errorf("create temp bundle: %w", err)
	}
	tmpPath := tmp.Name()
	n, err := io.Copy(tmp, io.LimitReader(br, args.MaxBytes+1))
	cerr := tmp.Close()
	if n > args.MaxBytes {
		_ = os.Remove(tmpPath)
		return api.PullBundleHeader{}, "", &UserError{
			Msg:  fmt.Sprintf("the git bundle from %s exceeded the %s limit", h.Name, formatCopySize(args.MaxBytes)),
			Hint: "Push the branch to a shared remote instead.",
			Code: "pull_too_big",
			Kind: KindRefused,
		}
	}
	if err != nil || cerr != nil {
		_ = os.Remove(tmpPath)
		if err == nil {
			err = cerr
		}
		return api.PullBundleHeader{}, "", fmt.Errorf("save bundle: %w", err)
	}
	if hdr.Size > 0 && n != hdr.Size {
		_ = os.Remove(tmpPath)
		return api.PullBundleHeader{}, "", &UserError{
			Msg:  fmt.Sprintf("the git bundle from %s was cut short (%d of %d bytes)", h.Name, n, hdr.Size),
			Hint: "Run the pull again, or check the connection to " + h.Name + ".",
			Code: "ssh_failed",
		}
	}
	waited = true
	if waitErr := proc.Wait(); waitErr != nil {
		_ = os.Remove(tmpPath)
		if ctx.Err() != nil {
			return api.PullBundleHeader{}, "", ctx.Err()
		}
		msg := tailStderr(proc.Stderr())
		if msg == "" {
			msg = waitErr.Error()
		}
		return api.PullBundleHeader{}, "", &UserError{
			Msg:  fmt.Sprintf("could not pull bundle from %s: %s", h.Name, CleanLine(msg)),
			Hint: brand.Name + " host doctor " + ShellWord(h.Name),
			Code: "ssh_failed",
		}
	}
	return hdr, tmpPath, nil
}

func pullBundleHostError(h Host, dir, code, msg, hint string) error {
	pe := &proto.Error{Code: code, Message: msg, Hint: hint}
	switch code {
	case "no_git":
		return &UserError{Msg: "git is not installed on " + h.Name, Hint: "Install git on " + h.Name + ", then pull again.", Code: code}
	case "not_a_repo":
		if dir != "" {
			msg = fmt.Sprintf("%s on %s is not in a git repository", CleanPath(dir), h.Name)
		} else {
			msg = CleanLine(msg)
		}
		return &UserError{Msg: msg, Hint: "Start the session in a repository or a worktree to pull its work.", Code: code}
	case "detached_head":
		return &UserError{Msg: CleanLine(msg), Hint: "Create a branch in the session, then pull again.", Code: code}
	default:
		ue := hostErrorOn(h.Name, pe)
		if ue.Hint == "" {
			ue.Hint = "Check the repository with git status on " + h.Name + "."
		}
		return ue
	}
}
