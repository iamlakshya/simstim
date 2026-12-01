package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/review"
	"github.com/iamlakshya/simstim/internal/schema"
)

func validateRunContinueFlags(a agents.Agent, wallLevel string) error {
	if !a.SupportsContinueConversation() {
		return &client.UserError{
			Msg:  a.Title + " does not support carrying local conversations with --continue",
			Hint: fmt.Sprintf("Start a fresh session with %s run %s, or use an agent with --continue support (%s).", brand.Name, a.Kind, strings.Join(agents.ConversationKinds(), ", ")),
			Code: "continue_unsupported",
			Kind: client.KindUsage,
		}
	}
	if wallLevel == "none" || wallLevel == "plain" {
		return &client.UserError{
			Msg:  "--continue needs a walled session so paths match your laptop",
			Hint: fmt.Sprintf("Run without --wall %s, such as %s run --continue %s.", wallLevel, brand.Name, a.Kind),
			Code: "continue_wall",
			Kind: client.KindRefused,
		}
	}
	return nil
}

func checkRunContinueConversations(settings client.Settings, h client.Host, laptopDir, agentKind string) error {
	sizes, err := client.ResolveSandboxSizes(settings, h)
	if err != nil {
		return err
	}
	return client.CheckProjectConversations("", laptopDir, "", agentKind, sizes.CPMax)
}

// Test hooks for conversation pull-back. When nil (production), offerPullConversation
// opens a single SFTP session via client.OpenSessionSFTPForRead and reuses it across
// probe and pull for non-interactive runs (--conversation or --pull=auto) so stopped
// sessions do not boot a temporary sandbox twice.
var (
	probeSessionConversation func(context.Context, client.Host, *client.Session, string, string) (client.ConversationProbe, error)
	pullSessionConversation  func(context.Context, client.Host, *client.Session, string, client.PullConversationOptions) (client.PullConversationResult, error)
)

func apiSecretsToStrings(in map[string]api.Secret) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if s := string(v); s != "" {
			out[k] = s
		}
	}
	return out
}

func sayConv(cmd *cobra.Command, format string, a ...any) {
	if cmd != nil && jsonOn(cmd) {
		return
	}
	fmt.Fprintf(ioOf(cmd).ErrOut, format, a...)
}

// confirmAndNoteCarriedConversation runs the user-facing confirmation when
// transcript scanning finds potential pasted secrets, and prints the required
// note that transcripts will live on the host as session data (decision 0067).
func confirmAndNoteCarriedConversation(ctx context.Context, cmd *cobra.Command, hostName string, conv *client.PreparedConversation) error {
	if conv == nil || len(conv.Files) == 0 {
		return nil
	}
	if len(conv.Findings) > 0 {
		p := prompts(cmd)
		summary := conv.FindingSummary()
		if !p.on {
			return &client.UserError{
				Msg:  "local conversation files may hold pasted secrets: " + client.CleanLine(summary),
				Hint: fmt.Sprintf("Remove the secrets from those transcripts, or start a fresh session with %s run %s.", brand.Name, conv.AgentKind),
				Code: "copy_sensitive",
				Kind: client.KindRefused,
			}
		}
		fmt.Fprintf(ioOf(cmd).ErrOut, "Warning: local %s conversation files may hold pasted secrets: %s.\n",
			conv.AgentKind, client.CleanLine(summary))
		ok, err := p.yesNo(ctx, fmt.Sprintf("Copy this conversation to %s anyway?", shownShort(hostName)), false)
		if err != nil {
			return err
		}
		if !ok {
			return &client.UserError{
				Msg:  "did not copy local conversation with possible secrets",
				Hint: fmt.Sprintf("Start a fresh session with %s run %s.", brand.Name, conv.AgentKind),
				Code: "copy_sensitive",
				Kind: client.KindRefused,
			}
		}
	}
	sayConv(cmd, "Carrying local %s conversation (%d %s, %s) to %s. Transcripts stay on the host as session data; any secrets pasted into them travel too.\n",
		conv.AgentKind, len(conv.Files), plural(len(conv.Files), "file", "files"), formatHumanBytes(conv.TotalBytes), shownShort(hostName))
	for _, sk := range conv.Skipped {
		sayConv(cmd, "Skipped %s.\n", client.CleanLine(sk))
	}
	return nil
}

type pullConversationOpts struct {
	Mode         string // PullModeAsk, PullModeAuto, PullModeNever
	Explicit     bool   // true when `pull --conversation` was passed
	Force        bool
	AllowFlagged bool
	PriorChanges []string // completed earlier steps (e.g. git pull) reported if a later prompt cancels
}

func checkPullConversationEligible(h client.Host, conn *client.Conn, s *client.Session, opt pullConversationOpts) (agents.Agent, bool, error) {
	if s == nil {
		return agents.Agent{}, false, nil
	}
	agent, ok := agents.Find(s.Agent)
	if !ok || !agent.SupportsContinueConversation() {
		if opt.Explicit {
			return agents.Agent{}, false, &client.UserError{
				Msg:  fmt.Sprintf("session %s runs %s, which does not support pulling conversations", shownShort(nameOf(*s)), s.Agent),
				Hint: fmt.Sprintf("Pull code changes without --conversation, or copy files with %s cp.", brand.Name),
				Code: "continue_unsupported",
				Kind: client.KindUsage,
			}
		}
		return agents.Agent{}, false, nil
	}
	if !api.IsWalled(s.Wall) {
		if opt.Explicit {
			return agents.Agent{}, false, &client.UserError{
				Msg:  fmt.Sprintf("session %s is not walled, so its conversation lives directly on %s", shownShort(nameOf(*s)), h.Name),
				Hint: fmt.Sprintf("Copy files from the host with %s cp.", brand.Name),
				Code: "continue_wall",
				Kind: client.KindRefused,
			}
		}
		return agents.Agent{}, false, nil
	}
	if opt.Mode == api.PullModeNever && !opt.Explicit {
		return agents.Agent{}, false, nil
	}
	if conn != nil && !conn.HasFeature(api.FeatureSFTP) {
		if opt.Explicit {
			return agents.Agent{}, false, &client.UserError{
				Msg:  "the helper on " + h.Name + " is too old to pull conversations",
				Hint: brand.Name + " host upgrade " + client.ShellQuote(h.Name),
				Code: "helper_old",
			}
		}
		return agents.Agent{}, false, nil
	}
	if !s.Alive || client.Ended(*s) {
		if conn != nil && !conn.HasFeature(api.FeatureContinue) {
			if opt.Explicit {
				return agents.Agent{}, false, &client.UserError{
					Msg:  "the helper on " + h.Name + " is too old to pull conversations from stopped sessions",
					Hint: brand.Name + " host upgrade " + client.ShellQuote(h.Name),
					Code: "helper_old",
				}
			}
			return agents.Agent{}, false, nil
		}
		// Avoid booting a temporary sandbox on stopped non-mirrored `new`
		// sessions unless the user explicitly passed --conversation.
		if !opt.Explicit && (s.Wall == nil || s.Wall.GuestHome == "") {
			return agents.Agent{}, false, nil
		}
	}
	return agent, true, nil
}

// offerPullConversation probes a session for new or updated project
// conversation files and, depending on mode/Explicit, asks or pulls them back
// into the laptop's agent conversation folder (decision 0067).
func offerPullConversation(ctx context.Context, cmd *cobra.Command, h client.Host, conn *client.Conn, s *client.Session, localDir string, opt pullConversationOpts) error {
	_, err := pullConversationForJSON(ctx, cmd, h, conn, s, localDir, opt)
	return err
}

func pullConversationForJSON(ctx context.Context, cmd *cobra.Command, h client.Host, conn *client.Conn, s *client.Session, localDir string, opt pullConversationOpts) (*schema.PullConversationResult, error) {
	agent, eligible, err := checkPullConversationEligible(h, conn, s, opt)
	if err != nil || !eligible {
		return nil, err
	}

	if localDir == "" {
		var err error
		localDir, err = os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("read current folder: %w", err)
		}
	}

	settings := client.StoreFromContext(ctx).LoadSettings()
	maxBytes, _, err := client.CheckCPMax(settings.Sandbox.CPMax)
	if err != nil {
		return nil, err
	}
	if maxBytes, err = cpMaxFor(settings, h, maxBytes); err != nil {
		return nil, err
	}

	reuseConn := probeSessionConversation == nil && pullSessionConversation == nil && (opt.Explicit || opt.Mode == api.PullModeAuto)
	var sharedSC *sftp.Client
	var sharedCloser io.Closer
	if reuseConn {
		octx, ocancel := context.WithTimeout(ctx, 2*time.Minute)
		sc, closer, oerr := client.OpenSessionSFTPForRead(octx, h, s)
		ocancel()
		if oerr != nil {
			return nil, handleConvProbeError(cmd, h, s, opt, oerr)
		}
		defer closer.Close()
		sharedSC = sc
		sharedCloser = closer
	}

	probe, err := runConvProbe(ctx, sharedSC, sharedCloser, h, s, localDir, maxBytes)
	if err != nil {
		return nil, handleConvProbeError(cmd, h, s, opt, err)
	}
	if probe.TotalFiles == 0 {
		if opt.Explicit {
			sayConv(cmd, "No %s conversation files found in %s on %s.\n", agent.Kind, shownShort(nameOf(*s)), shownShort(h.Name))
			return &schema.PullConversationResult{
				Agent:  agent.Kind,
				Target: probe.LocalTarget,
				Found:  false,
			}, nil
		}
		return nil, nil
	}
	if probe.NewFiles == 0 && !opt.Force {
		if opt.Explicit {
			sayConv(cmd, "Local %s conversation is already up to date with %s on %s.\n", agent.Kind, shownShort(nameOf(*s)), shownShort(h.Name))
			return &schema.PullConversationResult{
				Agent:     agent.Kind,
				Target:    probe.LocalTarget,
				Unchanged: probe.TotalFiles,
				UpToDate:  true,
				Found:     true,
			}, nil
		}
		return nil, nil
	}

	p := prompts(cmd)
	for _, ch := range opt.PriorChanges {
		p.changes().Add("%s", ch)
	}
	proceed, err := confirmOfferPullConversation(ctx, cmd, p, h, s, agent, probe, opt)
	if err != nil || !proceed {
		return nil, err
	}

	secrets := client.FetchPullReviewSecrets(ctx, settings, s)
	defer clear(secrets)

	confirmFlagged := func(res review.Result) (bool, error) {
		if !p.on {
			return false, nil
		}
		fmt.Fprintf(ioOf(cmd).ErrOut, "Flagged conversation content: %s\n", client.CleanLine(res.Summary()))
		return p.yesNo(ctx, "Copy this conversation to your laptop anyway?", false)
	}
	pullOpt := client.PullConversationOptions{
		Force:          opt.Force,
		AllowFlagged:   opt.AllowFlagged,
		MaxBytes:       maxBytes,
		Secrets:        secrets,
		ConfirmFlagged: confirmFlagged,
	}
	res, err := runConvPull(ctx, sharedSC, sharedCloser, h, s, localDir, pullOpt)
	if err != nil {
		return nil, err
	}
	reportPullConversationResult(cmd, h, s, agent, opt, res)
	upToDate := res.Files == 0 && len(res.Diverged) == 0 && len(res.Skipped) == 0
	return mapPullConversationResult(res, true, upToDate), nil
}

func runConvProbe(ctx context.Context, sharedSC *sftp.Client, sharedCloser io.Closer, h client.Host, s *client.Session, localDir string, maxBytes int64) (client.ConversationProbe, error) {
	opt := client.ProbeConversationOptions{MaxBytes: maxBytes}
	pctx, pcancel := context.WithTimeout(ctx, 45*time.Second)
	defer pcancel()
	if sharedSC != nil {
		var stopCancel func() bool
		if sharedCloser != nil {
			stopCancel = context.AfterFunc(pctx, func() { _ = sharedCloser.Close() })
			defer stopCancel()
		}
		probe, err := client.ProbeSessionConversationOnContext(pctx, sharedSC, s, localDir, opt)
		if err != nil && pctx.Err() != nil {
			return client.ConversationProbe{}, pctx.Err()
		}
		return probe, err
	}
	if probeSessionConversation != nil {
		return probeSessionConversation(pctx, h, s, localDir, "")
	}
	return client.ProbeSessionConversationWithOptions(pctx, h, s, localDir, opt)
}

func runConvPull(ctx context.Context, sharedSC *sftp.Client, sharedCloser io.Closer, h client.Host, s *client.Session, localDir string, opt client.PullConversationOptions) (client.PullConversationResult, error) {
	pullCtx, pullCancel := context.WithTimeout(ctx, 2*time.Minute)
	defer pullCancel()
	if sharedSC != nil {
		var stopCancel func() bool
		if sharedCloser != nil {
			stopCancel = context.AfterFunc(pullCtx, func() { _ = sharedCloser.Close() })
			defer stopCancel()
		}
		res, err := client.PullSessionConversationOnContext(pullCtx, sharedSC, s, localDir, opt)
		if err != nil && pullCtx.Err() != nil {
			return client.PullConversationResult{}, pullCtx.Err()
		}
		return res, err
	}
	if pullSessionConversation != nil {
		return pullSessionConversation(pullCtx, h, s, localDir, opt)
	}
	return client.PullSessionConversation(pullCtx, h, s, localDir, opt)
}

func handleConvProbeError(cmd *cobra.Command, h client.Host, s *client.Session, opt pullConversationOpts, err error) error {
	if opt.Explicit {
		return err
	}
	if ignorableConvProbeError(err) {
		return nil
	}
	sayConv(cmd, "Could not check %s on %s for conversation files: %s\n",
		shownShort(nameOf(*s)), shownShort(h.Name), client.CleanLine(err.Error()))
	return nil
}

func confirmOfferPullConversation(ctx context.Context, cmd *cobra.Command, p *prompter, h client.Host, s *client.Session, agent agents.Agent, probe client.ConversationProbe, opt pullConversationOpts) (bool, error) {
	if opt.Explicit || opt.Mode == api.PullModeAuto {
		return true, nil
	}
	count := probe.NewFiles
	if count == 0 && opt.Force {
		count = probe.TotalFiles
	}
	if !p.on {
		sayConv(cmd, "%s has %s conversation updates (%d %s, %s). Bring them back with: %s pull %s --conversation\n",
			shownShort(nameOf(*s)), agent.Kind, count, plural(count, "file", "files"), formatHumanBytes(probe.NewBytes),
			brand.Name, client.CommandTarget(h.Name, s.ID))
		return false, nil
	}
	q := fmt.Sprintf("Bring back %s conversation (%d %s, %s) to %s?",
		agent.Kind, count, plural(count, "file", "files"), formatHumanBytes(probe.NewBytes), client.CleanPath(probe.LocalTarget))
	return p.yesNo(ctx, q, false)
}

func reportPullConversationResult(cmd *cobra.Command, h client.Host, s *client.Session, agent agents.Agent, opt pullConversationOpts, res client.PullConversationResult) {
	if res.Files > 0 {
		sayConv(cmd, "Brought back %s conversation (%d %s, %s) to %s.\n",
			res.AgentKind, res.Files, plural(res.Files, "file", "files"), formatHumanBytes(res.Bytes), client.CleanPath(res.LocalTarget))
	} else if len(res.Diverged) == 0 && opt.Explicit {
		sayConv(cmd, "Local %s conversation is already up to date with %s on %s.\n", agent.Kind, shownShort(nameOf(*s)), shownShort(h.Name))
	}
	for _, div := range res.Diverged {
		sayConv(cmd, "Skipped %s (local conversation diverged; pass --force to replace).\n", client.CleanPath(div))
	}
	for _, sk := range res.Skipped {
		sayConv(cmd, "Skipped %s.\n", client.CleanLine(sk))
	}
}

func ignorableConvProbeError(err error) bool {
	var ue *client.UserError
	if !errors.As(err, &ue) {
		return false
	}
	switch ue.Code {
	case "sandbox_stopped", "cp_not_found", "helper_old", "wall_helper_old", "session_gone", "not_found":
		return true
	default:
		return false
	}
}

func formatHumanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d bytes", n)
	}
}
