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
	"github.com/iamlakshya/simstim/internal/schema"
)

func policyLogCmd() *cobra.Command {
	var in, door, since string
	var follow, asJSON bool
	cmd := &cobra.Command{
		Use:   "log",
		Short: "Show policy decisions from a session's trusted audit log",
		Long: "Reads the trusted audit log of a walled session, whether running or stopped. Filter by\n" +
			"door (--door) or time window (--since), or watch new entries live with --follow. With\n" +
			"--follow --json, prints one compact JSON object per line.",
		Example: "  " + brand.Name + " policy log --in my-vps/auth-fix\n" +
			"  " + brand.Name + " policy log --in my-vps/auth-fix --door net --since 1h\n" +
			"  " + brand.Name + " policy log --in my-vps/auth-fix --follow --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPolicyLog(cmd, in, door, since, follow, asJSON)
		},
	}
	addIn(cmd, &in, "the session whose audit log to read")
	cmd.Flags().StringVar(&door, "door", "", "only entries for one door: "+strings.Join(api.PolicyLogDoors, ", "))
	cmd.Flags().StringVar(&since, "since", "", "only entries newer than a duration (such as 1h) or RFC 3339 timestamp")
	addFollow(cmd, &follow, "keep watching and print new audit entries as they happen")
	addJSON(cmd, &asJSON)
	return cmd
}

func runPolicyLog(cmd *cobra.Command, in, door, since string, follow, asJSON bool) error {
	in, door, since, err := validatePolicyLogFlags(in, door, since)
	if err != nil {
		return err
	}
	if !follow {
		return runPolicyLogSnapshot(cmd, in, door, since, asJSON)
	}
	return runPolicyLogFollow(cmd, in, door, since, asJSON)
}

func validatePolicyLogFlags(in, door, since string) (cleanIn, cleanDoor, cleanSince string, err error) {
	cleanIn = strings.TrimSpace(in)
	if cleanIn == "" {
		return "", "", "", &client.UserError{
			Msg:  "say which session's policy log to show",
			Hint: brand.Name + " policy log --in my-vps/auth-fix",
			Code: "layer_missing",
			Kind: client.KindNeedsAnswer,
		}
	}
	cleanDoor = strings.ToLower(strings.TrimSpace(door))
	if cleanDoor != "" && !api.ValidPolicyLogDoor(cleanDoor) {
		return "", "", "", &client.UserError{
			Msg:  fmt.Sprintf("unknown policy log door %q", cleanDoor),
			Hint: "Use one of: " + strings.Join(api.PolicyLogDoors, ", ") + ".",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	cleanSince = strings.TrimSpace(since)
	if cleanSince != "" {
		if _, terr := time.Parse(time.RFC3339Nano, cleanSince); terr != nil {
			if _, _, derr := parseDurationFlag("--since", cleanSince, false, time.Second); derr != nil {
				return "", "", "", derr
			}
		}
	}
	return cleanIn, cleanDoor, cleanSince, nil
}

func runPolicyLogSnapshot(cmd *cobra.Command, in, door, since string, asJSON bool) error {
	return withSession(cmd, in, func(ctx context.Context, _ client.Host, conn *client.Conn, s *client.Session) error {
		res, err := conn.PolicyLog(ctx, api.PolicyLogArgs{
			ID:    s.ID,
			Door:  door,
			Since: since,
		})
		if err != nil {
			return err
		}
		if asJSON {
			entries := make([]schema.PolicyLogEntry, len(res.Entries))
			for i, e := range res.Entries {
				entries[i] = mapPolicyLogEntry(e)
			}
			return printJSON(entries)
		}
		if len(res.Entries) == 0 {
			fmt.Fprintln(cmd.OutOrStdout(), "No policy log entries.")
			return nil
		}
		for _, e := range res.Entries {
			fmt.Fprintln(cmd.OutOrStdout(), formatPolicyLogLine(e, time.Local))
		}
		return nil
	})
}

func runPolicyLogFollow(cmd *cobra.Command, in, door, since string, asJSON bool) error {
	a, err := resolveAddress(cmd, in, false)
	if err != nil {
		return err
	}
	var targetHost client.Host
	var targetID string
	err = a.open(cmd.Context(), cmd, func(_ context.Context, f found) error {
		if !f.conn.HasFeature(api.FeaturePolicyLog) {
			return &client.UserError{
				Msg:  "the helper on " + f.host.Name + " is too old for policy log",
				Hint: brand.Name + " host upgrade " + client.ShellQuote(f.host.Name),
				Code: "wall_helper_old",
			}
		}
		targetHost = f.host
		targetID = f.s.ID
		return nil
	})
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	req := api.PolicyLogArgs{
		ID:     targetID,
		Door:   door,
		Since:  since,
		Follow: true,
	}
	err = client.WatchPolicyLog(cmd.Context(), targetHost, req, func(e api.PolicyLogEntry) error {
		if asJSON {
			return writePolicyLogJSONLine(out, e)
		}
		if _, werr := fmt.Fprintln(out, formatPolicyLogLine(e, time.Local)); werr != nil {
			return fmt.Errorf("write policy log line: %w", werr)
		}
		return nil
	})
	if isCtxDone(cmd.Context()) {
		return nil
	}
	return err
}

func writePolicyLogJSONLine(w io.Writer, e api.PolicyLogEntry) error {
	line, err := json.Marshal(mapPolicyLogEntry(e))
	if err != nil {
		return fmt.Errorf("encode policy log JSON: %w", err)
	}
	if _, err := fmt.Fprintf(w, "%s\n", jsonSafe(line)); err != nil {
		return fmt.Errorf("write policy log JSON: %w", err)
	}
	return nil
}

func formatPolicyLogLine(e api.PolicyLogEntry, loc *time.Location) string {
	ts := "--:--:--"
	if e.Time != "" {
		if t, err := time.Parse(time.RFC3339Nano, e.Time); err == nil {
			if loc == nil {
				loc = time.UTC
			}
			ts = t.In(loc).Format("15:04:05")
		}
	}
	door := shown(e.Door)
	if door == "" {
		door = api.AuditEventDoor(e.Event)
	}
	event := shown(e.Event)
	detail := policyLogDetail(e)
	if detail == "" {
		return fmt.Sprintf("%s  %-6s  %s", ts, door, event)
	}
	return fmt.Sprintf("%s  %-6s  %-20s  %s", ts, door, event, detail)
}

func policyLogDetail(e api.PolicyLogEntry) string {
	var parts []string
	if e.Detail != "" {
		parts = append(parts, shown(e.Detail))
	}
	if e.Wall != "" {
		w := shown(e.Wall)
		if e.Driver != "" && e.Driver != e.Wall {
			w += " (" + shown(e.Driver) + ")"
		}
		parts = append(parts, w)
	}
	if e.Signal != "" {
		parts = append(parts, "signal "+shown(e.Signal))
	}
	if e.ExitCode != nil {
		parts = append(parts, fmt.Sprintf("exit %d", *e.ExitCode))
	}
	if e.OOM {
		parts = append(parts, "oom")
	}
	return strings.Join(parts, "  ")
}
