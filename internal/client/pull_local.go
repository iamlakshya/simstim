package client

import (
	"bytes"
	"context"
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
)

const (
	localGitMaxStdoutBytes = 32 << 20
	localGitMaxStderrBytes = 256 << 10
)

// CheckPullMode validates a --pull flag or [sessions] pull setting.
func CheckPullMode(raw string) (string, error) {
	mode, err := api.ParsePullMode(raw)
	if err != nil {
		msg, hint := err.Error(), "Pass --pull=auto, --pull=ask or --pull=never."
		if before, after, ok := strings.Cut(msg, ". Try: "); ok {
			msg, hint = before, after
		}
		return "", &UserError{Msg: msg, Hint: hint, Code: "bad_value", Kind: KindUsage}
	}
	return mode, nil
}

// DefaultPullBranch returns the default local branch name `<brand>/<name>`
// for pulling work back from a local-feel session (decision 0061).
func DefaultPullBranch(sessionName, sessionID string) string {
	seg := sanitizePullBranchSegment(sessionName)
	if seg == "" {
		seg = sanitizePullBranchSegment(sessionID)
	}
	if seg == "" {
		seg = "session"
	}
	return brand.Name + "/" + seg
}

func sanitizePullBranchSegment(raw string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.TrimSpace(raw) {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.'
		if !ok {
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
			continue
		}
		b.WriteRune(r)
		prevDash = r == '-'
	}
	seg := strings.Trim(b.String(), "-.")
	for strings.Contains(seg, "..") {
		seg = strings.ReplaceAll(seg, "..", "-")
	}
	for strings.HasSuffix(seg, ".lock") {
		seg = strings.TrimSuffix(seg, ".lock")
		seg = strings.Trim(seg, "-.")
	}
	return seg
}

// ProbePullBundle inspects a session's repository for new commits and
// uncommitted changes without downloading bundle bytes (decision 0061).
func ProbePullBundle(ctx context.Context, h Host, s *Session, opt PullBundleOptions) (PullBundleResult, error) {
	t, err := HostTransport(ctx, h, true)
	if err != nil {
		return PullBundleResult{}, err
	}
	return ProbePullBundleOn(ctx, t, h, s, opt)
}

// ProbePullBundleOn runs ProbePullBundle over an explicit Transport.
func ProbePullBundleOn(ctx context.Context, t Transport, h Host, s *Session, opt PullBundleOptions) (PullBundleResult, error) {
	if opt.LocalRepo == "" {
		opt.LocalRepo = "."
	}
	base, _ := localGitOut(ctx, opt.LocalRepo, "rev-parse", "--verify", "HEAD")
	hdr, _, err := fetchBundleStream(ctx, t, h, s, api.PullBundleArgs{
		Base:         base,
		Repo:         opt.Repo,
		IncludeDirty: opt.IncludeDirty,
		ProbeOnly:    true,
	})
	if err != nil {
		return PullBundleResult{}, err
	}
	if hdr.Repo == nil {
		return PullBundleResult{}, &UserError{
			Msg:  "could not read repository details from " + h.Name,
			Hint: brand.Name + " host upgrade " + ShellWord(h.Name),
			Code: "protocol",
		}
	}
	into := opt.Into
	if into == "" && hdr.Repo.Branch != "" && hdr.Repo.Branch != "HEAD" {
		into = hdr.Repo.Branch
	}
	return PullBundleResult{
		Branch:     hdr.Repo.Branch,
		Into:       into,
		Head:       hdr.Head,
		CommitHead: hdr.CommitHead,
		Dirty:      hdr.Repo.Dirty,
		Commits:    hdr.Commits,
		HasDirty:   hdr.HasDirty,
		NothingNew: hdr.Empty,
	}, nil
}

// sessionQuarantineSHAs returns all commit OIDs currently pointed to by
// quarantine refs or last-applied branch refs for (hostName, sessionID) in
// localRepo so AllowForceIfLastQuarantine still recognises the session's
// previous pull even after a declined stage-only detach, a pull --apply, or
// a branch switch.
func sessionQuarantineSHAs(ctx context.Context, localRepo, hostName, sessionID string) map[string]bool {
	sessionsPrefix := fmt.Sprintf("refs/%s/sessions/%s/%s", brand.Name, hostName, sessionID)
	pulledPrefix := fmt.Sprintf("refs/%s/pulled/%s/%s", brand.Name, hostName, sessionID)
	out, err := localGitOut(ctx, localRepo, "for-each-ref", "--format=%(objectname)", sessionsPrefix, pulledPrefix)
	if err != nil || out == "" {
		return nil
	}
	res := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		if sha := strings.TrimSpace(line); sha != "" {
			res[sha] = true
		}
	}
	return res
}

func checkBranchNotCheckedOut(ctx context.Context, repoDir, branch string) error {
	if branch == "" {
		return nil
	}
	targetRef := "refs/heads/" + branch
	out, err := localGitRawOut(ctx, repoDir, "worktree", "list", "--porcelain")
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("check checked-out worktrees: %w", err)
	}
	var wtPath string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			wtPath = ""
			continue
		}
		if p, ok := strings.CutPrefix(line, "worktree "); ok {
			wtPath = p
			continue
		}
		if b, ok := strings.CutPrefix(line, "branch "); ok && b == targetRef {
			msg := CleanLine(branch) + " is checked out in a working tree"
			if wtPath != "" {
				msg = fmt.Sprintf("%s is checked out in %s", CleanLine(branch), CleanPath(wtPath))
			}
			if cur, _ := localGitOut(ctx, repoDir, "symbolic-ref", "--quiet", "--short", "HEAD"); cur == branch {
				msg = CleanLine(branch) + " is the branch you have checked out here"
			}
			return &UserError{
				Msg:  msg,
				Hint: "Pull into another branch with --into, or switch branches first.",
				Code: "branch_checked_out",
			}
		}
	}
	cur, symErr := localGitOut(ctx, repoDir, "symbolic-ref", "--quiet", "--short", "HEAD")
	if symErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var ee *exec.ExitError
		if !errors.As(symErr, &ee) || ee.ExitCode() != 1 {
			return fmt.Errorf("check current branch: %w", symErr)
		}
		return nil
	}
	if cur == branch {
		return &UserError{
			Msg:  CleanLine(branch) + " is the branch you have checked out here",
			Hint: "Pull into another branch with --into, or switch branches first.",
			Code: "branch_checked_out",
		}
	}
	return nil
}

func localGitOut(ctx context.Context, dir string, args ...string) (string, error) {
	out, err := localGitRawOut(ctx, dir, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

type gitCmdError struct {
	msg string
	err error
}

func (e *gitCmdError) Error() string { return e.msg }
func (e *gitCmdError) Unwrap() error { return e.err }

func localGitRawOut(ctx context.Context, dir string, args ...string) ([]byte, error) {
	full := append([]string{"-C", dir, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &stdout, max: localGitMaxStdoutBytes + 1}
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: localGitMaxStderrBytes}
	err := cmd.Run()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, &gitCmdError{msg: msg, err: err}
	}
	if stdout.Len() > localGitMaxStdoutBytes {
		return nil, fmt.Errorf("git output exceeded %s limit", formatCopySize(localGitMaxStdoutBytes))
	}
	return stdout.Bytes(), nil
}

func localGitRun(ctx context.Context, dir string, args ...string) error {
	_, err := localGitOut(ctx, dir, args...)
	return err
}

func computePullDiffStat(ctx context.Context, repoDir, reviewBase, qSHA string) PullDiffStat {
	diffBase := reviewBase
	if diffBase == "" {
		diffBase = api.EmptyTreeOIDFor(qSHA)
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
		if api.IsValidGitOID(commitHead) {
			target = commitHead
		} else if parent, err := localGitOut(ctx, repoDir, "rev-parse", "--verify", qRef+"^"); err == nil && parent != "" {
			target = parent
		} else {
			return 0
		}
	}
	var out string
	var err error
	if api.IsValidGitOID(base) {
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

func writeBundleTempFile(ctx context.Context, r io.Reader, h Host, hdr api.PullBundleHeader, maxBytes int64) (string, error) {
	tmp, err := os.CreateTemp("", brand.Name+"-pull-*.bundle")
	if err != nil {
		return "", fmt.Errorf("create temp bundle: %w", err)
	}
	tmpPath := tmp.Name()
	n, err := io.Copy(tmp, io.LimitReader(r, maxBytes+1))
	cerr := tmp.Close()
	if ctx.Err() != nil {
		_ = os.Remove(tmpPath)
		return "", ctx.Err()
	}
	if n > maxBytes {
		_ = os.Remove(tmpPath)
		return "", &UserError{
			Msg:  fmt.Sprintf("the git bundle from %s exceeded the %s limit", h.Name, formatCopySize(maxBytes)),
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
		return "", fmt.Errorf("save bundle: %w", err)
	}
	if hdr.Size > 0 && n != hdr.Size {
		_ = os.Remove(tmpPath)
		return "", &UserError{
			Msg:  fmt.Sprintf("the git bundle from %s was cut short (%d of %d bytes)", h.Name, n, hdr.Size),
			Hint: "Run the pull again, or check the connection to " + h.Name + ".",
			Code: "ssh_failed",
		}
	}
	return tmpPath, nil
}
