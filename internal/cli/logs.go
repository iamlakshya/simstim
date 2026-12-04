package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/render"
	"github.com/iamlakshya/simstim/internal/schema"
)

func logsCmd() *cobra.Command {
	var since string
	var follow, asJSON bool
	cmd := &cobra.Command{
		Use:   "logs [<host>/<session>|-]",
		Short: "Show or follow a session's host-side logs",
		Long: "Merges a session's host-side process, sandbox and setup logs without showing the\n" +
			"agent's own output. Redacts alert destination credentials, session and host secret\n" +
			"values (raw, JSON-escaped and URL-escaped), and well-known token shapes (such as\n" +
			"GitHub, Anthropic, OpenAI, AWS, Stripe, Slack and PEM keys) using the same rules\n" +
			"as debug bundles. Works on running, stopped and ended sessions. Filter by time\n" +
			"window with --since, watch new lines live with --follow, or format machine output\n" +
			"with --json (--follow --json prints one compact JSON object per line). Without a\n" +
			"session, and at a terminal, it lets you pick one from a list. It does not wake a\n" +
			"stopped host.",
		Example: "  " + brand.Name + " logs my-vps/auth-fix\n" +
			"  " + brand.Name + " logs my-vps/auth-fix --since 1h\n" +
			"  " + brand.Name + " logs my-vps/auth-fix --follow --json",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLogs(cmd, args, since, follow, asJSON)
		},
	}
	addFollow(cmd, &follow, "keep watching and print new log lines as they happen")
	addSince(cmd, &since, "only entries newer than a duration (such as 1h) or RFC 3339 timestamp")
	addJSON(cmd, &asJSON)
	return cmd
}

func runLogs(cmd *cobra.Command, args []string, since string, follow, asJSON bool) error {
	cleanSince, err := validateSinceFlag(since)
	if err != nil {
		return err
	}
	a, err := sessionArg(cmd, args, false)
	if err != nil {
		return err
	}
	if !follow {
		return stoppedHost(cmd.Context(), a.host, runLogsSnapshot(cmd, a, cleanSince, asJSON))
	}
	return stoppedHost(cmd.Context(), a.host, runLogsFollow(cmd, a, cleanSince, asJSON))
}

func validateSinceFlag(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if _, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return s, nil
	}
	if _, _, err := parseDurationFlag("--since", s, false, time.Second); err != nil {
		return "", err
	}
	return s, nil
}

const cliLogsSnapshotTimeout = 60 * time.Second

// watchSessionLogs streams session log entries from a host. Tests replace it.
var watchSessionLogs = client.WatchSessionLogs

func runLogsSnapshot(cmd *cobra.Command, a address, since string, asJSON bool) error {
	return a.open(client.WithoutWake(cmd.Context()), cmd, func(ctx context.Context, f found) error {
		lctx, cancel := context.WithTimeout(ctx, cliLogsSnapshotTimeout)
		res, err := f.conn.SessionLogs(lctx, api.SessionLogsArgs{
			ID:    f.s.ID,
			Since: since,
		})
		cancel()
		if err != nil {
			return err
		}
		redactor, err := client.NewHostLogRedactorStrict(ctx, f.host, f.s.Secrets)
		if err != nil {
			return err
		}
		defer redactor.Clear()
		emitLogRedactionWarning(cmd, asJSON, redactor)
		for i, e := range res.Entries {
			res.Entries[i] = redactor.RedactEntry(e)
		}
		if asJSON {
			entries := make([]schema.SessionLogEntry, len(res.Entries))
			for i, e := range res.Entries {
				entries[i] = mapSessionLogEntry(e)
			}
			return printJSONCmd(cmd, entries)
		}
		if len(res.Entries) == 0 {
			return outPrintln(cmd, "No log entries.")
		}
		for _, e := range res.Entries {
			if err := outPrintln(cmd, render.FormatSessionLogLine(e, time.Local)); err != nil {
				return err
			}
		}
		return nil
	})
}

func runLogsFollow(cmd *cobra.Command, a address, since string, asJSON bool) error {
	var targetHost client.Host
	var targetID string
	var targetSecrets []string
	err := a.open(client.WithoutWake(cmd.Context()), cmd, func(_ context.Context, f found) error {
		if !f.conn.HasFeature(api.FeatureLogs) {
			return &client.UserError{
				Msg:  "the helper on " + f.host.Name + " is too old for logs",
				Hint: brand.Name + " host upgrade " + client.ShellQuote(f.host.Name),
				Code: "helper_old",
			}
		}
		targetHost = f.host
		targetID = f.s.ID
		targetSecrets = append([]string(nil), f.s.Secrets...)
		return nil
	})
	if err != nil {
		return err
	}
	redactor, err := client.NewHostLogRedactorStrict(cmd.Context(), targetHost, targetSecrets)
	if err != nil {
		return err
	}
	defer redactor.Clear()
	emitLogRedactionWarning(cmd, asJSON, redactor)
	out := ioOf(cmd).Out
	req := api.SessionLogsArgs{
		ID:     targetID,
		Since:  since,
		Follow: true,
	}
	err = watchSessionLogs(client.WithoutWake(cmd.Context()), targetHost, req, func(e api.SessionLogEntry) error {
		e = redactor.RedactEntry(e)
		if asJSON {
			return writeSessionLogJSONLine(out, e)
		}
		if _, werr := fmt.Fprintln(out, render.FormatSessionLogLine(e, time.Local)); werr != nil {
			return fmt.Errorf("write log line: %w", werr)
		}
		return nil
	})
	if isCtxDone(cmd.Context()) {
		return nil
	}
	return err
}

func emitLogRedactionWarning(cmd *cobra.Command, asJSON bool, redactor *client.LogRedactor) {
	if warn := client.FormatUnresolvedSecretWarning(redactor.Warnings()); warn != "" {
		fmt.Fprintf(stderrFor(cmd, asJSON, "secret_redaction_incomplete"), "%s\n", shownNote("Warning: "+warn+"."))
	}
}

func writeSessionLogJSONLine(w io.Writer, e api.SessionLogEntry) error {
	line, err := json.Marshal(mapSessionLogEntry(e))
	if err != nil {
		return fmt.Errorf("encode session log JSON: %w", err)
	}
	if _, err := fmt.Fprintf(w, "%s\n", jsonSafe(line)); err != nil {
		return fmt.Errorf("write session log JSON: %w", err)
	}
	return nil
}
