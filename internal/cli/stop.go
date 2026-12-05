package cli

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func stopCmd() *cobra.Command {
	var asJSON, keepMemory bool
	cmd := &cobra.Command{
		Use:   "stop <host>/<session>",
		Short: "Stop a session and keep its state for resume or restore",
		Long: "Stops a session and its systemd user unit on the host, while keeping its folder,\n" +
			"worktree and conversation so it can be resumed or restored later. On a microvm\n" +
			"sandbox, --keep-memory saves guest memory to disk so attach or resume picks up\n" +
			"running processes and development servers where they left off. Running stop without\n" +
			"--keep-memory on a paused session discards its saved memory. Use rm to stop a\n" +
			"session and remove its files.",
		Example: "  " + brand.Name + " stop my-vps/auth-fix\n" +
			"  " + brand.Name + " stop my-vps/auth-fix --keep-memory\n" +
			"  " + brand.Name + " stop my-vps/auth-fix --json",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := resolveAddress(cmd, args[0], false)
			if err != nil {
				return err
			}
			return a.open(cmd.Context(), cmd, func(ctx context.Context, f found) error {
				settings := loadSettingsContext(ctx, cmd)
				res, err := appFromContext(ctx).engine.StopSession(withHookCommand(ctx, cmd), engine.StopSessionRequest{
					Host:       &f.host,
					Conn:       f.conn,
					Target:     f.s,
					KeepMemory: keepMemory,
					Settings:   &settings,
				})
				if err != nil {
					return err
				}
				if asJSON {
					return printJSONCmd(cmd, res.ToSchema())
				}
				printStopText(cmd, res.Host.Name, &res.Result)
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&keepMemory, "keep-memory", false, "save the microvm's memory to disk so attach or resume picks up running processes")
	addJSON(cmd, &asJSON)
	return cmd
}

func stopSessionLabel(s client.Session) string {
	id := shown(s.ID)
	if name := shown(s.Name); name != "" && name != id {
		return name + " (" + id + ")"
	}
	return shown(nameOf(s))
}

func printStopText(cmd *cobra.Command, hostName string, res *client.StopResult) {
	label := stopSessionLabel(res.Session)
	host := shown(hostName)
	resumeCmd := sessionCommand(hostName, res.Session.ID, "resume")
	switch {
	case res.AlreadyStopped && res.MemoryKept:
		say(cmd, "%s on %s is already stopped (memory kept).\n", label, host)
	case res.AlreadyStopped:
		say(cmd, "%s on %s is already stopped.\n", label, host)
	case res.MemoryDiscarded:
		say(cmd, "Discarded saved memory for %s on %s. Resume it with %s.\n", label, host, resumeCmd)
	case len(res.Sessions) > 1:
		if res.MemoryKept {
			say(cmd, "Stopped sandbox on %s with memory kept (%d sessions):\n", host, len(res.Sessions))
		} else {
			say(cmd, "Stopped sandbox on %s (%d sessions):\n", host, len(res.Sessions))
		}
		for _, ss := range res.Sessions {
			say(cmd, "  %s\n", stopSessionLabel(ss))
		}
		say(cmd, "Resume it with %s.\n", sessionCommand(hostName, res.Sessions[0].ID, "resume"))
	case res.MemoryKept:
		say(cmd, "Stopped %s on %s with memory kept. Resume it with %s.\n", label, host, resumeCmd)
	default:
		say(cmd, "Stopped %s on %s. Resume it with %s.\n", label, host, resumeCmd)
	}
}
