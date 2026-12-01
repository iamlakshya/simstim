package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/review"
	"github.com/iamlakshya/simstim/internal/mutagen"
)

func mutagenSSHCmd() *cobra.Command {
	var cfgPath string
	cmd := &cobra.Command{
		Use:     "mutagen-ssh [-- <args>…]",
		Short:   "Internal SSH wrapper for Mutagen live sync",
		Long:    "Internal command run by Mutagen during live two-way sync to use the generated ssh-proxy config and run agent commands in $HOME.",
		Example: "  " + brand.Name + " mutagen-ssh --config ~/.ssh/" + brand.Name + "/config -- host uname -sm",
		Hidden:  true,
		Args:    cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := mutagen.RunSSHWrap(cmd.Context(), cfgPath, args); err != nil {
				return silentError{code: mutagen.ExitCodeFromError(err)}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "SSH config file for *."+brand.Name)
	return cmd
}

func mutagenSCPCmd() *cobra.Command {
	var cfgPath, homesPath string
	cmd := &cobra.Command{
		Use:     "mutagen-scp [-- <args>…]",
		Short:   "Internal SCP wrapper for Mutagen live sync",
		Long:    "Internal command run by Mutagen during live two-way sync to copy its agent into the session's $HOME over SFTP.",
		Example: "  " + brand.Name + " mutagen-scp --config cfg --homes homes.json -- file host:dst",
		Hidden:  true,
		Args:    cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := mutagen.RunSCPWrap(cmd.Context(), cfgPath, homesPath, args); err != nil {
				return silentError{code: mutagen.ExitCodeFromError(err)}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "SSH config file for *."+brand.Name)
	cmd.Flags().StringVar(&homesPath, "homes", "", "JSON map of session targets to remote HOME paths")
	return cmd
}

func startLocalMutagenSync(ctx context.Context, cmd *cobra.Command, h client.Host, s client.Session, laptopDir string) (localSyncHandle, error) {
	stateDir := client.StateDir()
	errOut := ioOf(cmd).ErrOut
	mutagen.WarnOnce(stateDir, errOut)
	exePath, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locate client executable for --sync: %w", err)
	}
	homeDir, _ := os.UserHomeDir()
	remoteWS := resolveSessionRemoteWorkspace(s)
	return mutagen.Start(ctx, mutagen.StartOptions{
		StateDir:        stateDir,
		HomeDir:         homeDir,
		ProxyBin:        proxyBinary(),
		ExePath:         exePath,
		HostName:        h.Name,
		SessionID:       s.ID,
		SessionName:     nameOf(s),
		LaptopDir:       laptopDir,
		RemoteWorkspace: remoteWS,
		RemoteHome:      resolveSessionRemoteHome(s),
		Ignore:          mutagenIgnoreLeftBehind(s),
		Stderr:          errOut,
	})
}

// mutagenIgnoreLeftBehind translates workspace-relative private paths skipped
// during mirroring into rooted Mutagen --ignore patterns relative to the synced
// directory so --sync does not immediately upload files left behind on the laptop.
func mutagenIgnoreLeftBehind(s client.Session) []string {
	if len(s.LeftOnLaptop) == 0 {
		return nil
	}
	sub := ""
	if s.Wall != nil && strings.HasPrefix(s.Wall.WorkspaceGuest, "/") && strings.HasPrefix(s.Cwd, s.Wall.WorkspaceGuest+"/") {
		sub = strings.TrimPrefix(s.Cwd, s.Wall.WorkspaceGuest+"/")
	}
	var out []string
	for _, rel := range s.LeftOnLaptop {
		p := strings.TrimPrefix(rel, "/")
		if sub != "" {
			trimmed, ok := strings.CutPrefix(p, sub+"/")
			if !ok {
				continue
			}
			p = trimmed
		}
		if p == "" {
			continue
		}
		out = append(out, "/"+escapeMutagenGlob(p))
	}
	return out
}

func escapeMutagenGlob(p string) string {
	var b strings.Builder
	b.Grow(len(p))
	for _, r := range p {
		switch r {
		case '*', '?', '[', ']', '\\':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func resolveSessionRemoteWorkspace(s client.Session) string {
	if strings.HasPrefix(s.Cwd, "/") {
		return s.Cwd
	}
	if s.Wall != nil && strings.HasPrefix(s.Wall.WorkspaceGuest, "/") {
		return s.Wall.WorkspaceGuest
	}
	return ""
}

func resolveSessionRemoteHome(s client.Session) string {
	if s.Wall != nil && strings.HasPrefix(s.Wall.GuestHome, "/") {
		return s.Wall.GuestHome
	}
	return ""
}

// stopSessionSync stops any managed Mutagen sync for (hostName, sessionID).
// It is a fast no-op when the session was not started with --sync.
func stopSessionSync(ctx context.Context, hostName, sessionID string) {
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	_ = mutagen.StopForSession(sctx, client.StateDir(), hostName, sessionID)
}

// Test hooks for offerPullOnDetach.
var (
	stageLocalPullBundle       = client.StagePullBundle
	applyStagedLocalPullBundle = client.ApplyStagedPullBundle
)

func offerPullOnDetach(ctx context.Context, cmd *cobra.Command, out localAttachOutcome) error {
	settings := client.LoadSettings()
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
	maxBytes, _, err := client.CheckPullMax(settings.Sandbox.PullMax)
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

	errOut := ioOf(cmd).ErrOut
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

	p := prompts(cmd)
	pullOpt.ConfirmFlagged = func(res review.Result) (bool, error) {
		if !p.on {
			return false, nil
		}
		fmt.Fprintf(errOut, "Flagged changes: %s\n", client.CleanLine(res.Summary()))
		return p.yesNo(ctx, "Update "+client.CleanLine(branch)+" with these flagged changes?", false)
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
