package cli

import (
	"context"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func renameCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "rename <host>/<session> <name>",
		Short:   "Rename a session",
		Example: "  " + brand.Name + " rename my-vps/auth-fix login-fix\n  " + brand.Name + " rename my-vps/auth-fix login-fix --json",
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			want := strings.TrimSpace(args[1])
			if want == "" {
				return &client.UserError{Msg: "a name is needed", Hint: "Pass a non-empty name for the session.", Code: "bad_name", Kind: client.KindUsage}
			}
			if err := client.CheckSessionName(want); err != nil {
				return err
			}
			return withSession(cmd, args[0], func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
				if err := conn.RenameSession(ctx, s.ID, want); err != nil {
					return err
				}
				updated := *s
				updated.Name = want
				client.StoreFromContext(ctx).RememberSession(h.Name, updated)
				if asJSON {
					return printJSONCmd(cmd, mapRenameResult(h.Name, *s, want))
				}
				say(cmd, "Renamed %s to %s on %s.\n", shown(nameOf(*s)), shown(want), shown(h.Name))
				return nil
			})
		},
	}
	addJSON(cmd, &asJSON)
	return cmd
}
