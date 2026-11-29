package client

import (
	"context"
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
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
	seg = strings.TrimSuffix(seg, ".lock")
	seg = strings.Trim(seg, "-.")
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
