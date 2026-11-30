package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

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
			inRepo := gitHere(cmd.Context(), "rev-parse", "--show-toplevel") == nil
			if wantGit && !inRepo {
				return &client.UserError{Msg: "this folder is not in a git repository", Hint: "Run pull again in your clone of the repository.", Code: "not_a_repo"}
			}
			return withSession(cmd, args[0], func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
				var gitRes *client.PullBundleResult
				if wantGit {
					var err error
					gitRes, err = pullGitFromSession(cmd, ctx, h, conn, s, into, repo, force, allowFlagged, includeDirty, apply)
					if err != nil {
						return err
					}
				}
				if asJSON {
					var convRes *schema.PullConversationResult
					if conversation {
						var err error
						convRes, err = pullConversationForJSON(ctx, cmd, h, conn, s, "", pullConversationOpts{
							Mode:         api.PullModeAsk,
							Explicit:     true,
							Force:        force,
							AllowFlagged: allowFlagged,
						})
						if err != nil {
							return err
						}
					}
					mode := "branch"
					switch {
					case !wantGit:
						mode = "conversation"
					case apply:
						mode = "apply"
					}
					fireCLILaptopHook(ctx, cmd, nil, client.HookInput{
						Event:   client.LaptopHookPull,
						Host:    h.Name,
						Session: client.HookSession(*s),
						Reason:  pullHookReason(mode, gitRes),
					})
					return printJSONCmd(cmd, mapPullResult(h.Name, *s, mode, gitRes, convRes))
				}
				if err := offerPullConversation(ctx, cmd, h, conn, s, "", pullConversationOpts{
					Mode:         api.PullModeAsk,
					Explicit:     conversation,
					Force:        force,
					AllowFlagged: allowFlagged,
				}); err != nil {
					return err
				}
				mode := "branch"
				switch {
				case !wantGit:
					mode = "conversation"
				case apply:
					mode = "apply"
				}
				fireCLILaptopHook(ctx, cmd, nil, client.HookInput{
					Event:   client.LaptopHookPull,
					Host:    h.Name,
					Session: client.HookSession(*s),
					Reason:  pullHookReason(mode, gitRes),
				})
				return nil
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

func pullGitFromSession(cmd *cobra.Command, ctx context.Context, h client.Host, conn *client.Conn, s *client.Session, into, repo string, force, allowFlagged, includeDirty, apply bool) (*client.PullBundleResult, error) {
	if conn.HasFeature(api.FeaturePullBundle) {
		return pullBundle(cmd, ctx, h, conn, s, into, repo, force, allowFlagged, includeDirty, apply)
	}
	if includeDirty || apply {
		flag := "--include-dirty"
		if apply {
			flag = "--apply"
		}
		return nil, &client.UserError{
			Msg:  "the helper on " + h.Name + " is too old for " + flag,
			Hint: brand.Name + " host add " + h.Name + " (updates the helper)",
			Code: "helper_old",
		}
	}
	return pull(ctx, cmd, h, s, into, force)
}

func pullBundle(cmd *cobra.Command, ctx context.Context, h client.Host, conn *client.Conn, s *client.Session, into, repo string, force, allowFlagged, includeDirty, apply bool) (*client.PullBundleResult, error) {
	settings := client.LoadSettings()
	maxBytes, _, err := client.CheckPullMax(settings.Sandbox.PullMax)
	if err != nil {
		return nil, err
	}
	secrets := fetchPullReviewSecrets(ctx, settings, s)
	defer clear(secrets)

	p := prompts(cmd)
	confirm := func(res review.Result) (bool, error) {
		if !p.on {
			return false, nil
		}
		errPrintf(cmd, "Flagged changes: %s\n", client.CleanLine(res.Summary()))
		if apply {
			return p.yesNo("Apply these flagged changes to the working tree?", false)
		}
		return p.yesNo("Update the local branch with these flagged changes?", false)
	}
	res, err := client.PullBundle(ctx, h, s, client.PullBundleOptions{
		LocalRepo:      ".",
		Into:           into,
		Repo:           repo,
		Force:          force,
		Apply:          apply,
		AllowFlagged:   allowFlagged,
		IncludeDirty:   includeDirty,
		MaxBytes:       maxBytes,
		Secrets:        secrets,
		ConfirmFlagged: confirm,
	})
	if err != nil {
		return nil, err
	}
	if !res.NothingNew {
		recordHead := res.CommitHead
		if recordHead == "" && !res.HasDirty {
			recordHead = res.Head
		}
		if conn != nil && recordHead != "" {
			_ = conn.RecordPulled(ctx, s.ID, []string{recordHead})
		}
	}
	if !jsonOn(cmd) {
		printPullBundleResult(ioOf(cmd).ErrOut, h, s, res, includeDirty, apply)
	}
	return &res, nil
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

// fetchPullReviewSecrets best-effort fetches locally configured secret values
// for the session without prompting, so review can flag accidental secret leaks
// in added lines (spec 7.1). Secrets that are unconfigured or require terminal
// interaction are silently skipped so pull never blocks on them.
func fetchPullReviewSecrets(ctx context.Context, settings client.Settings, s *client.Session) map[string]string {
	if s == nil {
		return nil
	}
	seen := map[string]bool{}
	var names []string
	for _, list := range [][]string{s.Secrets, s.BoundSecrets, s.ExposedSecrets} {
		for _, n := range list {
			if n != "" && !seen[n] && client.ValidSecretName(n) {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	out := make(map[string]string, len(names))
	for _, name := range names {
		cfg, ok, err := settings.SecretConfig(name)
		if err != nil || !ok || cfg.Run == "" || cfg.Kind == client.SecretKindSSHKey {
			continue
		}
		vals, err := client.FetchSecrets(ctx, settings, []string{name}, false)
		if err != nil {
			continue
		}
		if v := string(vals[name]); v != "" {
			out[name] = v
		}
	}
	return out
}

func pull(ctx context.Context, cmd *cobra.Command, h client.Host, s *client.Session, into string, force bool) (*client.PullBundleResult, error) {
	if h.SSH == "" {
		return nil, &client.UserError{Msg: fmt.Sprintf("pull needs SSH, and %s is reached through %s", h.Name, h.Target()), Hint: "Push the branch from the session to a remote you share, then fetch it here.", Code: "needs_ssh"}
	}
	repo, err := client.SessionRepo(ctx, h, s.Cwd)
	if err != nil {
		return nil, err
	}
	if repo.Branch == "HEAD" {
		return nil, &client.UserError{Msg: client.CleanLine(s.Name) + " has no branch checked out (a detached HEAD)", Hint: "Create a branch in the session, then pull again.", Code: "detached_head"}
	}
	if into == "" {
		into = repo.Branch
	}
	if cur, _ := gitOut(ctx, "symbolic-ref", "--quiet", "--short", "HEAD"); cur == into {
		return nil, &client.UserError{Msg: client.CleanLine(into) + " is the branch you have checked out here", Hint: "Pull into another branch with --into, or switch branches first.", Code: "branch_checked_out"}
	}
	sshCmd, err := client.GitSSHCommandContext(ctx, h)
	if err != nil {
		return nil, err
	}
	git := exec.CommandContext(ctx, "git", client.FetchArgs(h, repo.Root, repo.Branch, into, force)...)
	git.Env = append(os.Environ(), "GIT_SSH_COMMAND="+sshCmd)
	out, err := git.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(msg, "non-fast-forward") || strings.Contains(msg, "rejected") {
			return nil, &client.UserError{Msg: fmt.Sprintf("%s here has commits that %s on %s does not", client.CleanLine(into), client.CleanLine(repo.Branch), h.Name), Hint: "Pull into another branch with --into, or replace it with --force.", Code: "branch_diverged"}
		}
		return nil, &client.UserError{Msg: "git fetch failed: " + client.CleanLine(msg), Hint: "Check that ssh " + h.SSH + " works, then run the git fetch yourself.", Code: "fetch_failed"}
	}
	errOut := ioOf(cmd).ErrOut
	ahead, _ := gitOut(ctx, "rev-list", "--count", into, "^HEAD")
	head, _ := gitOut(ctx, "rev-parse", "--verify", "refs/heads/"+into)
	if !jsonOn(cmd) {
		fmt.Fprintf(errOut, "Fetched %s from %s on %s into %s", shown(repo.Branch), shown(nameOf(*s)), shown(h.Name), shown(into))
		if ahead != "" && ahead != "0" {
			fmt.Fprintf(errOut, ": %s commits that your current branch does not have", ahead)
		}
		fmt.Fprintln(errOut, ".")
		if repo.Dirty > 0 {
			fmt.Fprintf(errOut, "The session has %d files with uncommitted changes; they stay on the host until they are committed there.\n", repo.Dirty)
		}
		fmt.Fprintf(errOut, "Next: git diff HEAD...%s\n", client.ShellQuote(into))
	}
	return &client.PullBundleResult{
		Branch: repo.Branch,
		Into:   into,
		Head:   head,
		Dirty:  repo.Dirty,
		Ahead:  ahead,
	}, nil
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
