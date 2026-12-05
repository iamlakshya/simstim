package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/review"
	"github.com/iamlakshya/simstim/internal/schema"
)

func pullCmd() *cobra.Command {
	var into, repo string
	var force, allowFlagged, includeDirty, apply, conversation, asJSON bool
	cmd := &cobra.Command{
		Use:   "pull <host>/<session>",
		Short: "Bring a session's branch into the git repository you are in",
		Long: "Fetches the branch that the session's folder has checked out, as a git bundle verified into a quarantine ref,\n" +
			"reviews flagged files, and updates a branch of the current repository: the same name, or --into.\n" +
			"Pass --apply to apply the reviewed changes directly to your working tree as staged changes with a\n" +
			"three-way merge instead of updating a branch. Works over any host transport. Use --repo when a session\n" +
			"holds more than one repository, --include-dirty to snapshot uncommitted files on top, and --conversation\n" +
			"to bring the session's agent conversation back without asking (interactively, pull offers when\n" +
			"the session has new conversation files for this folder). Alone, --conversation brings back only\n" +
			"the conversation; combine it with --into, --repo, --include-dirty or --apply to pull both.",
		Example: "  " + brand.Name + " pull my-vps/auth-fix\n" +
			"  " + brand.Name + " pull my-vps/auth-fix --into review/auth-fix\n" +
			"  " + brand.Name + " pull my-vps/auth-fix --apply\n" +
			"  " + brand.Name + " pull my-vps/auth-fix --include-dirty --apply\n" +
			"  " + brand.Name + " pull my-vps/auth-fix --include-dirty --into " + brand.Name + "/auth-fix\n" +
			"  " + brand.Name + " pull my-vps/auth-fix --conversation\n" +
			"  " + brand.Name + " pull my-vps/auth-fix --repo api\n" +
			"  " + brand.Name + " pull my-vps/auth-fix --apply --json",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkPullFlags(into, force, apply); err != nil {
				return err
			}
			wantGit := !conversation || into != "" || repo != "" || includeDirty || apply
			if wantGit {
				if err := cmd.Context().Err(); err != nil {
					return err
				}
				if gitHere(cmd.Context(), "rev-parse", "--show-toplevel") != nil {
					if err := cmd.Context().Err(); err != nil {
						return err
					}
					return &client.UserError{Msg: "this folder is not in a git repository", Hint: "Run pull again in your clone of the repository.", Code: "not_a_repo"}
				}
			}
			addr, err := resolveAddress(cmd, args[0], false)
			if err != nil {
				return err
			}
			var host client.Host
			var sess client.Session
			var hasBundle, hasSFTP, hasContinue bool
			if err := addr.open(cmd.Context(), cmd, func(_ context.Context, f found) error {
				host, sess = f.host, *f.s
				hasBundle = f.conn.HasFeature(api.FeaturePullBundle)
				hasSFTP = f.conn.HasFeature(api.FeatureSFTP)
				hasContinue = f.conn.HasFeature(api.FeatureContinue)
				return nil
			}); err != nil {
				return err
			}
			return runPullWithSession(cmd.Context(), cmd, host, nil, &sess, pullRunOpts{
				wantGit:       wantGit,
				into:          into,
				repo:          repo,
				force:         force,
				allowFlagged:  allowFlagged,
				includeDirty:  includeDirty,
				apply:         apply,
				conversation:  conversation,
				asJSON:        asJSON,
				knownFeatures: true,
				hasBundle:     hasBundle,
				hasSFTP:       hasSFTP,
				hasContinue:   hasContinue,
			})
		},
	}
	cmd.Flags().StringVar(&into, "into", "", "the local branch to fetch into (default: the session's branch name)")
	cmd.Flags().StringVar(&repo, "repo", "", "the repository base name to pull when the session holds more than one")
	addForce(cmd, &force, "move the local branch even when the fetch is not a fast-forward")
	cmd.Flags().BoolVar(&apply, "apply", false, "apply the session's changes to the working tree as staged changes with a three-way merge instead of updating a branch")
	cmd.Flags().BoolVar(&allowFlagged, "allow-flagged", false, "update the branch or working tree even when the diff touches flagged files")
	cmd.Flags().BoolVar(&includeDirty, "include-dirty", false, "include uncommitted and untracked files as a snapshot commit on top of the session's HEAD")
	cmd.Flags().BoolVar(&conversation, "conversation", false, "bring the session's agent conversation back to this laptop without asking (conversation only unless combined with --into, --repo, --include-dirty or --apply)")
	addJSON(cmd, &asJSON)
	return cmd
}

type pullRunOpts struct {
	wantGit, force, allowFlagged, includeDirty, apply, conversation, asJSON bool
	into, repo                                                              string
	knownFeatures, hasBundle, hasSFTP, hasContinue                          bool
}

func runPullWithSession(ctx context.Context, cmd *cobra.Command, h client.Host, conn *client.Conn, s *client.Session, o pullRunOpts) error {
	var gitRes *client.PullBundleResult
	if o.wantGit {
		useBundle := o.hasBundle
		if !o.knownFeatures && conn != nil {
			useBundle = conn.HasFeature(api.FeaturePullBundle)
		}
		var err error
		gitRes, err = pullGitFromSession(ctx, cmd, h, conn, s, o.into, o.repo, o.force, o.allowFlagged, o.includeDirty, o.apply, useBundle)
		if err != nil {
			return err
		}
	}
	mode := pullModeName(o.wantGit, o.apply)
	if o.asJSON {
		var convRes *schema.PullConversationResult
		if o.conversation {
			var err error
			convRes, err = pullConversationForJSON(ctx, cmd, h, conn, s, "", pullConversationOpts{
				Mode:          api.PullModeAsk,
				Explicit:      true,
				Force:         o.force,
				AllowFlagged:  o.allowFlagged,
				KnownFeatures: o.knownFeatures,
				HasSFTP:       o.hasSFTP,
				HasContinue:   o.hasContinue,
			})
			if err != nil {
				return err
			}
		}
		firePullLaptopHook(ctx, cmd, h.Name, *s, mode, gitRes)
		return printJSONCmd(cmd, mapPullResult(h.Name, *s, mode, gitRes, convRes))
	}
	if err := offerPullConversation(ctx, cmd, h, conn, s, "", pullConversationOpts{
		Mode:          api.PullModeAsk,
		Explicit:      o.conversation,
		Force:         o.force,
		AllowFlagged:  o.allowFlagged,
		PriorChanges:  pullPriorChanges(s, gitRes, o.apply),
		KnownFeatures: o.knownFeatures,
		HasSFTP:       o.hasSFTP,
		HasContinue:   o.hasContinue,
	}); err != nil {
		return err
	}
	firePullLaptopHook(ctx, cmd, h.Name, *s, mode, gitRes)
	return nil
}

func pullPriorChanges(s *client.Session, gitRes *client.PullBundleResult, apply bool) []string {
	if gitRes == nil || gitRes.NothingNew {
		return nil
	}
	if apply {
		return []string{"applied changes from " + shownShort(nameOf(*s)) + " to the working tree"}
	}
	return []string{"updated local branch " + shownShort(gitRes.Into)}
}

func pullModeName(wantGit, apply bool) string {
	switch {
	case !wantGit:
		return "conversation"
	case apply:
		return "apply"
	default:
		return "branch"
	}
}

func firePullLaptopHook(ctx context.Context, cmd *cobra.Command, host string, s client.Session, mode string, gitRes *client.PullBundleResult) {
	fireCLILaptopHook(ctx, cmd, nil, client.HookInput{
		Event:   client.LaptopHookPull,
		Host:    host,
		Session: client.HookSession(s),
		Reason:  pullHookReason(mode, gitRes),
	})
}

func pullHookReason(mode string, gitRes *client.PullBundleResult) string {
	switch {
	case mode == "conversation":
		return "conversation"
	case gitRes != nil && gitRes.NothingNew:
		return "nothing new"
	case mode == "apply":
		return "applied to working tree"
	case gitRes != nil && gitRes.Into != "":
		return "branch " + gitRes.Into
	default:
		return mode
	}
}

func checkPullFlags(into string, force, apply bool) error {
	if apply && into != "" {
		return &client.UserError{
			Msg:  "--apply and --into cannot be used together",
			Hint: "Drop --into to apply to the working tree, or drop --apply to update a branch.",
			Code: "usage",
			Kind: client.KindUsage,
		}
	}
	if apply && force {
		return &client.UserError{
			Msg:  "--apply and --force cannot be used together",
			Hint: "Drop --force when applying to the working tree.",
			Code: "usage",
			Kind: client.KindUsage,
		}
	}
	return nil
}

func pullGitFromSession(ctx context.Context, cmd *cobra.Command, h client.Host, conn *client.Conn, s *client.Session, into, repo string, force, allowFlagged, includeDirty, apply, useBundle bool) (*client.PullBundleResult, error) {
	if !useBundle && (includeDirty || apply || repo != "") {
		flag := "--include-dirty"
		switch {
		case apply:
			flag = "--apply"
		case repo != "":
			flag = "--repo"
		}
		return nil, &client.UserError{
			Msg:  "the helper on " + h.Name + " is too old for " + flag,
			Hint: brand.Name + " host upgrade " + client.ShellWord(h.Name),
			Code: "helper_old",
		}
	}
	return pullSessionGit(ctx, cmd, h, conn, s, into, repo, force, allowFlagged, includeDirty, apply, useBundle)
}

func pullSessionGit(ctx context.Context, cmd *cobra.Command, h client.Host, conn *client.Conn, s *client.Session, into, repo string, force, allowFlagged, includeDirty, apply, useBundle bool) (*client.PullBundleResult, error) {
	settings := loadSettingsContext(ctx, cmd)
	pullMaxRaw := settings.Sandbox.PullMax
	if h.Sandbox != nil && strings.TrimSpace(h.Sandbox.PullMax) != "" {
		pullMaxRaw = h.Sandbox.PullMax
	}
	maxBytes, _, err := client.CheckPullMax(pullMaxRaw)
	if err != nil {
		return nil, err
	}
	secrets := client.FetchPullReviewSecrets(ctx, settings, s)
	defer clear(secrets)

	p := prompts(cmd)
	confirm := func(res review.Result) (bool, error) {
		if !p.on {
			return false, nil
		}
		errPrintf(cmd, "Flagged changes: %s\n", client.CleanLine(res.Summary()))
		if apply {
			return p.yesNo(ctx, "Apply these flagged changes to the working tree?", false)
		}
		return p.yesNo(ctx, "Update the local branch with these flagged changes?", false)
	}
	opt := client.PullBundleOptions{
		LocalRepo:       ".",
		Into:            into,
		Repo:            repo,
		Force:           force,
		Apply:           apply,
		AllowFlagged:    allowFlagged,
		IncludeDirty:    includeDirty,
		MaxBytes:        maxBytes,
		TransferTimeout: 2 * time.Minute,
		Secrets:         secrets,
		ConfirmFlagged:  confirm,
	}
	var res client.PullBundleResult
	if useBundle {
		res, err = client.PullBundle(ctx, h, s, opt)
	} else {
		res, err = client.PullLegacySSH(ctx, h, s, opt)
	}
	if err != nil {
		return nil, err
	}
	if useBundle {
		if err := recordPulledResult(ctx, cmd, h, conn, s, res, includeDirty, apply); err != nil {
			return nil, err
		}
	}
	if !jsonOn(cmd) {
		printPullBundleResult(ioOf(cmd).ErrOut, h, s, res, includeDirty, apply)
	}
	return &res, nil
}

func recordPulledResult(ctx context.Context, cmd *cobra.Command, h client.Host, conn *client.Conn, s *client.Session, res client.PullBundleResult, includeDirty, apply bool) error {
	recordHead := res.CommitHead
	if recordHead == "" && !res.HasDirty && !res.NothingNew {
		recordHead = res.Head
	}
	if recordHead == "" {
		return nil
	}
	rerr := recordPulled(ctx, h, conn, s.ID, recordHead)
	if rerr == nil {
		return nil
	}
	if !jsonOn(cmd) {
		printPullBundleResult(ioOf(cmd).ErrOut, h, s, res, includeDirty, apply)
	}
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(rerr, context.Canceled) {
		cause := rerr
		if errors.Is(ctx.Err(), context.Canceled) {
			cause = ctx.Err()
		}
		return recordPulledCancelError(cmd, h, s, res, apply, cause, rerr) //nolint:contextcheck // its Try: line parses a command line, which builds the command tree and runs nothing
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return recordPulledTimeoutError(cmd, h, s, res, apply, ctx.Err(), rerr) //nolint:contextcheck // its Try: line parses a command line, which builds the command tree and runs nothing
	}
	return recordPulledError(cmd, h, s, res, apply, rerr) //nolint:contextcheck // its Try: line parses a command line, which builds the command tree and runs nothing
}

var recordPulled = recordPulledOnHost

func recordPulledOnHost(ctx context.Context, h client.Host, conn *client.Conn, sessionID, commitHead string) error {
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if conn != nil {
		return conn.RecordPulled(rctx, sessionID, []string{commitHead})
	}
	c, err := client.Dial(rctx, h, false)
	if err != nil {
		return err
	}
	defer c.Close()
	return c.RecordPulled(rctx, sessionID, []string{commitHead})
}

func recordPulledDoneAndHint(cmd *cobra.Command, h client.Host, s *client.Session, res client.PullBundleResult, apply bool) (done, hint string) {
	done = "the commits are already in your local repository"
	switch {
	case !res.NothingNew && apply:
		done = "applied changes to your working tree"
	case !res.NothingNew && res.Into != "":
		done = "updated local branch " + client.CleanLine(res.Into)
	case !res.NothingNew:
		done = "fetched changes locally"
	}
	retryCmd := sessionCommand(h.Name, s.ID, "pull")
	if cmd != nil && cmd.Parent() != nil {
		retryCmd = tryAddress(cmd, h.Name, s.ID)
	}
	hint = retryCmd
	if retryCmd != lsOf(h.Name) {
		hint = fmt.Sprintf("Run %s again once %s answers so it records the pulled commits.", retryCmd, shown(h.Name))
	}
	return done, hint
}

func recordPulledError(cmd *cobra.Command, h client.Host, s *client.Session, res client.PullBundleResult, apply bool, err error) error {
	done, hint := recordPulledDoneAndHint(cmd, h, s, res, apply)
	return &client.UserError{
		Msg:  fmt.Sprintf("%s, but could not mark commits as pulled on %s: %s", done, shown(h.Name), client.CleanLine(err.Error())),
		Hint: hint,
		Code: "record_pulled_failed",
		Kind: client.KindFailed,
	}
}

func recordPulledCancelError(cmd *cobra.Command, h client.Host, s *client.Session, res client.PullBundleResult, apply bool, cause, rerr error) error {
	done, hint := recordPulledDoneAndHint(cmd, h, s, res, apply)
	return &combinedReportError{
		rep: report{
			msg:         fmt.Sprintf("%s, but cancelled before marking commits as pulled on %s", done, shown(h.Name)),
			try:         hint,
			fallbackTry: hint,
			code:        "cancelled",
			kind:        client.KindCancelled,
			user:        true,
		},
		primary:  cause,
		cleanErr: rerr,
	}
}

func recordPulledTimeoutError(cmd *cobra.Command, h client.Host, s *client.Session, res client.PullBundleResult, apply bool, cause, rerr error) error {
	done, hint := recordPulledDoneAndHint(cmd, h, s, res, apply)
	return &combinedReportError{
		rep: report{
			msg:         fmt.Sprintf("%s, but timed out before marking commits as pulled on %s", done, shown(h.Name)),
			try:         hint,
			fallbackTry: hint,
			code:        "pull_record_timeout",
			kind:        client.KindTimeout,
			user:        true,
		},
		primary:  cause,
		cleanErr: rerr,
	}
}

func printPullBundleResult(w io.Writer, h client.Host, s *client.Session, res client.PullBundleResult, includeDirty, apply bool) {
	if res.NothingNew {
		fmt.Fprintf(w, "Nothing new on %s from %s on %s.\n", pullBranchLabel(res.Branch), client.CleanLine(s.Name), h.Name)
		printPullDirtyNote(w, res.Dirty, includeDirty, apply)
		return
	}
	if apply {
		fmt.Fprintf(w, "Applied %s from %s on %s to the working tree", pullBranchLabel(res.Branch), client.CleanLine(s.Name), h.Name)
		if stat := formatPullDiffStat(res.Stat); stat != "" {
			fmt.Fprintf(w, " (%s)", stat)
		}
		if res.HasDirty {
			fmt.Fprintf(w, " (including uncommitted changes)")
		}
		fmt.Fprintln(w, ".")
		printPullDirtyNote(w, res.Dirty, res.HasDirty, true)
		fmt.Fprintln(w, "Next: git status && git diff HEAD")
		return
	}
	fmt.Fprintf(w, "Fetched %s from %s on %s into %s", client.CleanLine(res.Branch), client.CleanLine(s.Name), h.Name, client.CleanLine(res.Into))
	if res.Ahead != "" && res.Ahead != "0" {
		fmt.Fprintf(w, ": %s commits that your current branch does not have", res.Ahead)
	}
	if res.HasDirty {
		fmt.Fprintf(w, " (including uncommitted changes)")
	}
	fmt.Fprintln(w, ".")
	if stat := formatPullDiffStat(res.Stat); stat != "" {
		fmt.Fprintf(w, "Changes: %s.\n", stat)
	}
	printPullDirtyNote(w, res.Dirty, res.HasDirty, false)
	fmt.Fprintf(w, "Next: git diff HEAD...%s\n", client.ShellQuote(res.Into))
}

func printPullDirtyNote(w io.Writer, dirty int, included, apply bool) {
	if dirty <= 0 || included {
		return
	}
	if apply {
		fmt.Fprintf(w, "The session has %d files with uncommitted changes; pass --include-dirty to apply them too.\n", dirty)
		return
	}
	fmt.Fprintf(w, "The session has %d files with uncommitted changes; they stay on the host until they are committed there.\n", dirty)
}

func pullBranchLabel(branch string) string {
	b := client.CleanLine(branch)
	if b == "" || b == "HEAD" {
		return "changes"
	}
	return b
}

func formatPullDiffStat(s client.PullDiffStat) string {
	if s.Files <= 0 {
		return ""
	}
	return fmt.Sprintf("%d %s, +%d -%d", s.Files, plural(s.Files, "file", "files"), s.Insertions, s.Deletions)
}

func fetchPullReviewSecrets(ctx context.Context, settings client.Settings, s *client.Session) map[string]string {
	return client.FetchPullReviewSecrets(ctx, settings, s)
}

func gitHere(ctx context.Context, args ...string) error {
	_, err := gitOut(ctx, args...)
	return err
}

func gitOut(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "git", args...).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return "", fmt.Errorf("git %s: %s", args[0], strings.TrimSpace(string(ee.Stderr)))
		}
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	return strings.TrimSpace(string(out)), nil
}
