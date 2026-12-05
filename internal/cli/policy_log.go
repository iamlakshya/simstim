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

func policyLogCmd() *cobra.Command {
	var in, door, since string
	var follow, asJSON bool
	cmd := &cobra.Command{
		Use:   "log",
		Short: "Show policy decisions from a session's trusted audit log",
		Long: "Reads the trusted audit log of a walled session, whether running or stopped, and prints\n" +
			"one readable line per event by door. Filter by door (--door) or time window (--since),\n" +
			"or watch new entries live with --follow. With --json, each entry's detail is a structured\n" +
			"object (run '" + brand.Name + " api schema policy_log' for its schema); --follow --json\n" +
			"prints one compact JSON object per line.",
		Example: "  " + brand.Name + " policy log --in my-vps/auth-fix\n" +
			"  " + brand.Name + " policy log --in my-vps/auth-fix --door net --since 1h\n" +
			"  " + brand.Name + " policy log --in my-vps/auth-fix --follow --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPolicyLog(cmd, in, door, since, follow, asJSON)
		},
	}
	addIn(cmd, &in, "the session whose audit log to read")
	cmd.Flags().StringVar(&door, "door", "", "only entries for one door: "+strings.Join(api.PolicyLogDoors(), ", "))
	addSince(cmd, &since, "only entries newer than a duration (such as 1h) or RFC 3339 timestamp")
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
			Hint: "Use one of: " + strings.Join(api.PolicyLogDoors(), ", ") + ".",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	cleanSince, err = validateSinceFlag(since)
	if err != nil {
		return "", "", "", err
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
			return printJSONCmd(cmd, entries)
		}
		out := &errWriter{w: ioOf(cmd).Out}
		if len(res.Entries) == 0 {
			fmt.Fprintln(out, "No policy log entries.")
			return out.err
		}
		for _, e := range res.Entries {
			fmt.Fprintln(out, formatPolicyLogLine(e, time.Local))
		}
		return out.err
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
	out := ioOf(cmd).Out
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
	return render.FormatPolicyLogLine(e, loc)
}
