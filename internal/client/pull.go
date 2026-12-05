package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client/review"
	"github.com/iamlakshya/simstim/internal/proto"
)

// GitSSHCommand is the ssh command line for GIT_SSH_COMMAND, so git reaches
// a host the way the client does: through the client's own SSH config and
// shared connection, with no forwarding.
func GitSSHCommand(h Host) (string, error) {
	return GitSSHCommandContext(context.Background(), h)
}

// GitSSHCommandContext is GitSSHCommand bounded by ctx.
func GitSSHCommandContext(ctx context.Context, h Host) (string, error) {
	s := &SSH{Host: h, Store: explicitStoreFromContext(ctx)}
	args, err := s.baseArgs()
	if err != nil {
		return "", err
	}
	args = append(args, NoPortForwards()...)
	if err := s.checkUntrustedSetEnv(ctx, args); err != nil {
		return "", err
	}
	parts := []string{"ssh"}
	for _, a := range args {
		parts = append(parts, ShellQuote(a))
	}
	return strings.Join(parts, " "), nil
}

// RepoInfo is what pull needs to know about the git repository a session's
// folder is in, on the host: its top folder (Root), its branch, or "HEAD"
// when detached, and the count of files with uncommitted changes (Dirty).
type RepoInfo = api.RepoInfo

// SessionRepo asks the host about the git repository at dir. The helper
// runs git there in its git operation repo.info: with the repository's hooks
// and fsmonitor off, and in a scope under the sessions' slice when the host
// has a systemd user manager.
func SessionRepo(ctx context.Context, h Host, dir string) (RepoInfo, error) {
	s := &SSH{Host: h, Store: explicitStoreFromContext(ctx)}
	req, err := json.Marshal(api.RepoInfoArgs{Dir: dir, Changes: true})
	if err != nil {
		return RepoInfo{}, fmt.Errorf("write the request for the repository: %w", err)
	}
	out, err := s.Run(ctx, RemoteHelper(storeFromContext(ctx).HelperVersionContext(ctx))+" git-op "+api.GitOpRepoInfo, bytes.NewReader(req))
	if err != nil {
		if ctx.Err() != nil {
			return RepoInfo{}, ctx.Err()
		}
		var ue *UserError
		if errors.As(err, &ue) {
			return RepoInfo{}, err
		}
		return RepoInfo{}, &UserError{Msg: fmt.Sprintf("could not ask %s about the repository at %s: %s", h.Name, CleanPath(dir), CleanLine(err.Error())),
			Hint: brand.Name + " host doctor " + ShellWord(h.Name), Code: "ssh_failed"}
	}
	return parseRepoInfo(h, dir, out)
}

// parseRepoInfo reads the answer of repo.info about dir on h. Each text
// that it prints from the host passes the cleaner (hostError, CleanLine,
// CleanPath): a filter of the repository writes what git says.
func parseRepoInfo(h Host, dir string, out []byte) (RepoInfo, error) {
	var ans struct {
		Error *proto.Error  `json:"error"`
		Repo  *api.RepoInfo `json:"repo"`
	}
	if err := json.Unmarshal(out, &ans); err != nil || (ans.Error == nil && ans.Repo == nil) {
		// The host's output shows escaped to ASCII: it is the host's text.
		return RepoInfo{}, &UserError{Msg: fmt.Sprintf("could not read what %s said about the repository at %s: %+q", h.Name, CleanPath(dir), CleanLine(strings.TrimSpace(string(out)))),
			Hint: brand.Name + " host add " + h.Name + " (reinstalls the helper)", Code: "protocol"}
	}
	switch e := ans.Error; {
	case e == nil:
		return *ans.Repo, nil
	case e.Code == "no_git":
		return RepoInfo{}, &UserError{Msg: "git is not installed on " + h.Name, Hint: "Install git on " + h.Name + ", then pull again.", Code: e.Code}
	case e.Code == "not_a_repo":
		return RepoInfo{}, &UserError{Msg: fmt.Sprintf("%s on %s is not in a git repository", CleanPath(dir), h.Name), Hint: "Start the session in a repository or a worktree to pull its work.", Code: e.Code}
	default:
		ue := hostErrorOn(h.Name, e)
		if ue.Hint == "" {
			ue.Hint = "Check the repository with git status on " + h.Name + "."
		}
		return RepoInfo{}, ue
	}
}

// hostErrorOn is hostError, cleaned, for an answer of host. The helper's
// git errors say "on this host", and the client names the host instead. A
// git_scope error's hint runs the host doctor for that host.
func hostErrorOn(host string, e *proto.Error) *UserError {
	ue := hostError(e)
	switch e.Code {
	case api.CodeGitScope:
		ue.Hint = brand.Name + " host doctor " + CleanLine(host)
		fallthrough
	case api.CodeGitHooks, api.CodeGitTimeout, api.CodeGitVersion:
		ue.Msg = strings.Replace(ue.Msg, "on this host", "on "+CleanLine(host), 1)
	}
	return ue
}

// WorktreeNote is what a delete on host says about the session's worktree,
// and what to try when an error kept it, cleaned and formatted as
// hostErrorOn does.
func WorktreeNote(host string, res DeleteResult) (note, hint string) {
	if res.WorktreeCode == "" {
		return CleanPath(res.Worktree), ""
	}
	ue := hostErrorOn(host, &proto.Error{Code: res.WorktreeCode, Message: res.Worktree, Hint: res.WorktreeHint})
	return ue.Msg, ue.Hint
}

func sessionSecretNames(s *Session) []string {
	if s == nil {
		return nil
	}
	seen := map[string]bool{}
	var names []string
	for _, list := range [][]string{s.Secrets, s.BoundSecrets, s.ExposedSecrets} {
		for _, n := range list {
			if n != "" && !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	return names
}

// FetchPullReviewSecrets best-effort fetches locally configured secret values
// for s without prompting, so pull and conversation review can flag accidental
// secret leaks in added lines (spec 7.1). Secrets that are unconfigured or
// require terminal interaction are silently skipped so pull never blocks.
func FetchPullReviewSecrets(ctx context.Context, settings Settings, s *Session) map[string]string {
	names := sessionSecretNames(s)
	if len(names) == 0 {
		return nil
	}
	out := make(map[string]string, len(names))
	for _, name := range names {
		if !ValidSecretName(name) {
			continue
		}
		cfg, ok, err := settings.SecretConfig(name)
		if err != nil || !ok || cfg.Run == "" || cfg.Kind == SecretKindSSHKey {
			continue
		}
		vals, err := FetchSecrets(ctx, settings, []string{name}, false)
		if err != nil {
			continue
		}
		if v := string(vals[name]); v != "" {
			out[name] = v
		}
	}
	return out
}

// FetchImageSaveSecrets strictly fetches every non-SSH-key secret configured
// on s so image save can scan the staged filesystem for accidental leaks.
// Unlike FetchPullReviewSecrets, any missing configuration, host-grant refusal,
// or fetch failure refuses the save rather than scanning with an incomplete
// dictionary or leaking secrets to a forbidden host.
func FetchImageSaveSecrets(ctx context.Context, settings Settings, h Host, s *Session, terminal bool) (map[string]api.Secret, error) {
	names := sessionSecretNames(s)
	if len(names) == 0 {
		return nil, nil
	}
	toFetch := make([]string, 0, len(names))
	for _, name := range names {
		if !ValidSecretName(name) {
			return nil, &UserError{
				Msg:  fmt.Sprintf("cannot scan image for invalid secret name %q", CleanLine(name)),
				Hint: "Inspect the session secrets before saving an image.",
				Code: "image_secret_invalid",
				Kind: KindRefused,
			}
		}
		cfg, ok, err := settings.SecretConfig(name)
		if err != nil {
			return nil, &UserError{Msg: err.Error(), Hint: configCheckHint(), Code: "bad_config", Kind: KindUsage}
		}
		if ok && cfg.Kind == SecretKindSSHKey {
			continue
		}
		if !ok || cfg.Run == "" {
			return nil, &UserError{
				Msg:  fmt.Sprintf("cannot scan image for session secret %s: it is not configured in config.toml", name),
				Hint: fmt.Sprintf("Restore %s under [secrets] in %s so image save can verify no secret leaks into the image.", name, storeFromContext(ctx).SettingsPath()),
				Code: "image_secret_missing",
				Kind: KindRefused,
			}
		}
		toFetch = append(toFetch, name)
	}
	if len(toFetch) == 0 {
		return nil, nil
	}
	if err := CheckSecretGrant(settings, h, toFetch); err != nil {
		return nil, err
	}
	return FetchSecrets(ctx, settings, toFetch, terminal)
}

func withPullTransferTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func pullBundleWithTimeout(ctx context.Context, t Transport, h Host, s *Session, opt PullBundleOptions) (PullBundleResult, error) {
	stageCtx, cancel := withPullTransferTimeout(ctx, opt.TransferTimeout)
	defer cancel()
	if t == nil {
		var err error
		t, err = HostTransport(stageCtx, h, true)
		if err != nil {
			return PullBundleResult{}, err
		}
	}
	staged, err := StagePullBundleOn(stageCtx, t, h, s, opt)
	cancel()
	if err != nil || staged.NothingNew {
		return staged, err
	}
	return ApplyStagedPullBundle(ctx, h, s, staged, opt)
}

// PullLegacySSH fetches a session's branch over SSH from an older host helper
// that lacks pull-bundle, while still enforcing quarantine fetch, fsck object
// validation, flagged-file review and atomic branch updates.
func PullLegacySSH(ctx context.Context, h Host, s *Session, opt PullBundleOptions) (PullBundleResult, error) {
	if h.SSH == "" {
		return PullBundleResult{}, &UserError{
			Msg:  fmt.Sprintf("pull needs SSH, and %s is reached through %s", h.Name, h.Target()),
			Hint: "Push the branch from the session to a remote you share, then fetch it here.",
			Code: "needs_ssh",
		}
	}
	if opt.LocalRepo == "" {
		opt.LocalRepo = "."
	}
	stageCtx, stageCancel := withPullTransferTimeout(ctx, opt.TransferTimeout)
	defer stageCancel()
	repo, err := SessionRepo(stageCtx, h, s.Cwd)
	if err != nil {
		return PullBundleResult{}, err
	}
	if repo.Branch == "" || repo.Branch == "HEAD" {
		return PullBundleResult{}, &UserError{
			Msg:  CleanLine(s.Name) + " has no branch checked out (a detached HEAD)",
			Hint: "Create a branch in the session, then pull again.",
			Code: "detached_head",
		}
	}
	if err := validateGitBranchName(ctx, opt.LocalRepo, repo.Branch, "protocol", "Check the branch name on "+h.Name+"."); err != nil {
		return PullBundleResult{}, err
	}
	into := opt.Into
	if into == "" {
		into = repo.Branch
	}
	if err := validateGitBranchName(ctx, opt.LocalRepo, into, "bad_branch", "Pass a valid git branch name with --into."); err != nil {
		return PullBundleResult{}, err
	}
	if err := checkBranchNotCheckedOut(ctx, opt.LocalRepo, into); err != nil {
		return PullBundleResult{}, err
	}
	sshCmd, err := GitSSHCommandContext(ctx, h)
	if err != nil {
		return PullBundleResult{}, err
	}

	base, _ := localGitOut(ctx, opt.LocalRepo, "rev-parse", "--verify", "HEAD")
	qRef := fmt.Sprintf("refs/%s/sessions/%s/%s/%s-%s", brand.Name, h.Name, s.ID, repo.Branch, stageQuarantineNonce())
	prevQSHAs := sessionQuarantineSHAs(ctx, opt.LocalRepo, h.Name, s.ID)
	refspec := "+refs/heads/" + repo.Branch + ":" + qRef
	maxBytes := opt.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultPullMaxBytes
	}

	if err := runLegacySSHFetch(stageCtx, opt.LocalRepo, sshCmd, h.SSH+":"+repo.Root, refspec, h.Name, h.SSH, maxBytes); err != nil {
		return PullBundleResult{}, err
	}
	stageCancel()

	qSHA, err := localGitOut(ctx, opt.LocalRepo, "rev-parse", "--verify", qRef)
	if err != nil {
		return PullBundleResult{}, fmt.Errorf("resolve %s: %w", qRef, err)
	}
	reviewBase := ""
	if base != "" {
		if mb, merr := localGitOut(ctx, opt.LocalRepo, "merge-base", base, qSHA); merr == nil && mb != "" {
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
	if err := enforcePullReview(h, s, reviewBase, qRef, rev, opt); err != nil {
		return PullBundleResult{}, err
	}
	qSHA, ahead, err := applyPulledBranch(ctx, opt, h, s.ID, repo.Branch, into, qSHA, prevQSHAs)
	if err != nil {
		return PullBundleResult{}, err
	}
	return PullBundleResult{
		Branch:        repo.Branch,
		Into:          into,
		Head:          qSHA,
		CommitHead:    qSHA,
		QuarantineRef: qRef,
		ReviewBase:    reviewBase,
		Dirty:         repo.Dirty,
		Ahead:         ahead,
		Stat:          stat,
		Review:        rev,
	}, nil
}

func runLegacySSHFetch(ctx context.Context, localRepo, sshCmd, remoteURL, refspec, hostName, sshTarget string, maxBytes int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fetchCtx, cancelFetch := context.WithCancel(ctx)
	defer cancelFetch()

	effectiveSSH := sshCmd
	var capProxy *legacySSHCapProxy
	if maxBytes > 0 {
		var perr error
		capProxy, perr = startLegacySSHCapProxy(cancelFetch, hostName, sshCmd, maxBytes)
		if perr != nil {
			return perr
		}
		defer capProxy.Close()
		effectiveSSH = capProxy.sshCmd
	}

	fetchCmd := exec.CommandContext(fetchCtx, "git",
		"-C", localRepo,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "ssh.variant=simple",
		"-c", "transfer.fsckObjects=true",
		"-c", "fetch.fsckObjects=true",
		"fetch", "--no-tags", "--no-recurse-submodules", remoteURL, refspec,
	)
	fetchCmd.Env = append(os.Environ(), "GIT_SSH_COMMAND="+effectiveSSH)
	var stdout, stderr bytes.Buffer
	fetchCmd.Stdout = &limitedBuffer{buf: &stdout, max: localGitMaxStderrBytes}
	fetchCmd.Stderr = &limitedBuffer{buf: &stderr, max: localGitMaxStderrBytes}
	runErr := runOwnedCmd(fetchCmd, 2*time.Second, true)
	capProxy.Close()
	if capProxy.Exceeded() {
		return &UserError{
			Msg:  fmt.Sprintf("the git transfer from %s exceeded the %s limit", hostName, formatCopySize(maxBytes)),
			Hint: "Push the branch to a shared remote instead.",
			Code: "pull_too_big",
			Kind: KindRefused,
		}
	}
	if runErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" {
			msg = runErr.Error()
		}
		return &UserError{
			Msg:  "git fetch failed: " + CleanLine(msg),
			Hint: "Check that " + SSHCommand(sshTarget) + " works, then run the git fetch yourself.",
			Code: "fetch_failed",
		}
	}
	return nil
}
