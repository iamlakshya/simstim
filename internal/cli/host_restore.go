package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func hostRestoreCmd() *cobra.Command {
	var all, asJSON bool
	cmd := &cobra.Command{
		Use:     "restore <host>",
		Short:   "Start again the sessions that a host restart stopped",
		Long:    "Starts again the sessions that a host restart stopped. The host also does this when it starts.",
		Example: "  " + brand.Name + " host restore my-vps\n  " + brand.Name + " host restore my-vps --all --json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			h, err := storeOf(cmd).FindHost(args[0])
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
			defer cancel()
			conn, err := client.Dial(ctx, h, true)
			if err != nil {
				return err
			}
			defer conn.Close()
			res, err := conn.Restore(ctx, all)
			if err != nil {
				return err
			}
			failed := 0
			for _, it := range res {
				if it.Action == "failed" {
					failed++
				}
			}
			if asJSON {
				if err := printJSONCmd(cmd, schema.HostRestoreResult{
					V:       schema.Version,
					Host:    h.Name,
					Results: mapRestoreItems(res),
				}); err != nil {
					return err
				}
				if failed > 0 {
					return silentError{code: 1}
				}
				return nil
			}
			if len(res) == 0 {
				say(cmd, "Nothing to restore on %s.\n", h.Name)
			}
			ew := &errWriter{w: ioOf(cmd).Out}
			printRestore(ew, res)
			if ew.err != nil {
				return ew.err
			}
			if failed > 0 {
				return &client.UserError{
					Msg:  fmt.Sprintf("could not restore %d %s on %s", failed, plural(failed, "session", "sessions"), h.Name),
					Hint: fmt.Sprintf("%s host doctor %s", brand.Name, client.ShellQuote(h.Name)),
					Code: "restore_failed",
					Kind: client.KindFailed,
				}
			}
			return nil
		},
	}
	addAll(cmd, &all, "also restart sessions that crashed without a host restart")
	addJSON(cmd, &asJSON)
	return cmd
}
