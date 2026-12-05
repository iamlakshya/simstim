package cli

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// Test hooks for offerPullOnDetach.
var (
	stageLocalPullBundle       = client.StagePullBundle
	applyStagedLocalPullBundle = client.ApplyStagedPullBundle
)

func offerPullOnDetach(ctx context.Context, cmd *cobra.Command, out localAttachOutcome) error {
	settings, err := client.StoreFromContext(ctx).LoadSettingsStrict()
	if err != nil {
		return err
	}
	mode := out.PullMode
	if mode == "" {
		mode = settings.Sessions.Pull
	}
	if mode == "" {
		mode = api.PullModeAsk
	}
	if mode == api.PullModeNever {
		return nil
	}
	if !out.SyncEnabled && isLocalGitRepo(ctx, out.LaptopDir) {
		if err := offerGitPullOnDetach(ctx, cmd, out, settings, mode); err != nil {
			return err
		}
	}
	return offerPullConversation(ctx, cmd, out.Host, nil, &out.Session, out.LaptopDir, pullConversationOpts{
		Mode: mode,
	})
}

func offerGitPullOnDetach(ctx context.Context, cmd *cobra.Command, out localAttachOutcome, settings client.Settings, mode string) error {
	pullMaxRaw := settings.Sandbox.PullMax
	if out.Host.Sandbox != nil && strings.TrimSpace(out.Host.Sandbox.PullMax) != "" {
		pullMaxRaw = out.Host.Sandbox.PullMax
	}
	maxBytes, _, err := client.CheckPullMax(pullMaxRaw)
	if err != nil {
		return err
	}
	secrets := fetchPullReviewSecrets(ctx, settings, &out.Session)
	defer clear(secrets)
	branch := client.DefaultPullBranch(out.Session.Name, out.Session.ID)
	pullOpt := client.PullBundleOptions{
		LocalRepo:                  out.LaptopDir,
		Into:                       branch,
		IncludeDirty:               true,
		AllowForceIfLastQuarantine: true,
		MaxBytes:                   maxBytes,
		Secrets:                    secrets,
	}

	errOut := ioFrom(ctx).ErrOut
	if cmd != nil {
		errOut = ioOf(cmd).ErrOut
	}
	stageCtx, stageCancel := context.WithTimeout(ctx, 2*time.Minute)
	staged, err := stageLocalPullBundle(stageCtx, out.Host, &out.Session, pullOpt)
	stageCancel()
	if err != nil {
		if ignorablePullProbeError(err) {
			return nil
		}
		fmt.Fprintf(errOut, "Could not check %s on %s for changes to pull: %s\n",
			shownShort(nameOf(out.Session)), shownShort(out.Host.Name), client.CleanLine(err.Error()))
		return nil
	}
	if staged.NothingNew || (staged.Commits == 0 && !staged.HasDirty && staged.Stat.Files == 0) {
		return nil
	}

	p := &prompter{out: errOut}
	if cmd != nil {
		p = prompts(cmd)
	}

	// Refuse hard-blocked findings (such as .gitmodules with CR) immediately
	// without offering to pull them.
	if _, hard := staged.Review.HardBlocked(); hard {
		applyCtx, applyCancel := context.WithTimeout(ctx, 30*time.Second)
		defer applyCancel()
		_, err := applyStagedLocalPullBundle(applyCtx, out.Host, &out.Session, staged, pullOpt)
		return err
	}

	summary := formatDetachPullSummary(staged)
	if mode == api.PullModeAsk {
		if !p.on {
			fmt.Fprintf(errOut, "%s: %s. Pull with: %s pull %s --include-dirty --into %s\n",
				shownShort(nameOf(out.Session)), summary, brand.Name, client.CommandTarget(out.Host.Name, out.Session.ID), client.ShellQuote(branch))
			return nil
		}
		question := fmt.Sprintf("%s: %s. Pull into %s?", shownShort(nameOf(out.Session)), summary, client.CleanLine(branch))
		ok, perr := p.yesNo(ctx, question, false)
		if perr != nil {
			return perr
		}
		if !ok {
			return nil
		}
	}

	// Prompt for flagged changes using the outer context before starting the
	// 30-second git-apply deadline so human review time cannot expire applyCtx.
	if staged.Review.Flagged() && !pullOpt.AllowFlagged && p.on {
		fmt.Fprintf(errOut, "Flagged changes: %s\n", client.CleanLine(staged.Review.Summary()))
		ok, perr := p.yesNo(ctx, "Update "+client.CleanLine(branch)+" with these flagged changes?", false)
		if perr != nil {
			return perr
		}
		if ok {
			pullOpt.AllowFlagged = true
		}
	}

	applyCtx, applyCancel := context.WithTimeout(ctx, 30*time.Second)
	defer applyCancel()
	res, err := applyStagedLocalPullBundle(applyCtx, out.Host, &out.Session, staged, pullOpt)
	if err != nil {
		return err
	}
	if res.NothingNew {
		return nil
	}
	pulledSummary := formatDetachPullSummary(res)
	if pulledSummary == "" {
		pulledSummary = summary
	}
	fmt.Fprintf(errOut, "Pulled %s into %s (working tree unchanged).\nNext: git diff HEAD...%s\n",
		pulledSummary, client.CleanLine(res.Into), client.ShellQuote(res.Into))
	fireCLILaptopHook(ctx, cmd, &settings, client.HookInput{
		Event:   client.LaptopHookPull,
		Host:    out.Host.Name,
		Session: client.HookSession(out.Session),
		Reason:  pullHookReason("branch", &res),
	})
	return nil
}

func isLocalGitRepo(ctx context.Context, dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	gctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(gctx, "git", "-C", dir, "rev-parse", "--show-toplevel")
	return cmd.Run() == nil
}

func ignorablePullProbeError(err error) bool {
	var ue *client.UserError
	if !errors.As(err, &ue) {
		return false
	}
	switch ue.Code {
	case "not_a_repo", "no_git", "helper_old", "cwd_missing", "unborn_head", "session_not_found", "detached_head":
		return true
	default:
		return false
	}
}

func formatDetachPullSummary(res client.PullBundleResult) string {
	var parts []string
	switch {
	case res.Commits > 0 && res.HasDirty:
		parts = append(parts, fmt.Sprintf("%d %s (plus uncommitted)", res.Commits, plural(res.Commits, "commit", "commits")))
	case res.Commits > 0:
		parts = append(parts, fmt.Sprintf("%d %s", res.Commits, plural(res.Commits, "commit", "commits")))
	case res.HasDirty:
		switch {
		case res.Stat.Files > 0:
			parts = append(parts, "uncommitted")
		case res.Dirty > 0:
			parts = append(parts, fmt.Sprintf("%d uncommitted %s", res.Dirty, plural(res.Dirty, "file", "files")))
		default:
			parts = append(parts, "uncommitted changes")
		}
	}
	if stat := formatPullDiffStat(res.Stat); stat != "" {
		parts = append(parts, stat)
	}
	if flagged := res.Review.FlaggedCount(); flagged > 0 {
		parts = append(parts, fmt.Sprintf("%d flagged", flagged))
	}
	return strings.Join(parts, ", ")
}
