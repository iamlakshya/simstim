package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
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
			Hint: brand.Name + " host upgrade " + h.Name,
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
	if out, err := localGitRawOut(ctx, repoDir, "worktree", "list", "--porcelain"); err == nil && len(out) > 0 {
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
	}
	if cur, _ := localGitOut(ctx, repoDir, "symbolic-ref", "--quiet", "--short", "HEAD"); cur == branch {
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

func localGitRawOut(ctx context.Context, dir string, args ...string) ([]byte, error) {
	full := append([]string{"-C", dir, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &stdout, max: localGitMaxStdoutBytes + 1}
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: localGitMaxStderrBytes}
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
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
