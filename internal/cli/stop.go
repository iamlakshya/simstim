package cli

import (
	"context"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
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
			return withSession(cmd, args[0], func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
				stopCtx := ctx
				if keepMemory {
					var cancel context.CancelFunc
					stopCtx, cancel = context.WithTimeout(ctx, 120*time.Second)
					defer cancel()
				}
				res, err := conn.StopWith(stopCtx, client.StopArgs{ID: s.ID, KeepMemory: keepMemory})
				if err != nil {
					return err
				}
				stopSessionSync(ctx, h.Name, s.ID)
				for _, ss := range res.Sessions {
					stopSessionSync(ctx, h.Name, ss.ID)
				}
				stopReason := ""
				switch {
				case res.AlreadyStopped && res.MemoryKept:
					stopReason = "already stopped (memory kept)"
				case res.AlreadyStopped:
					stopReason = "already stopped"
				case res.MemoryDiscarded:
					stopReason = "memory discarded"
				case res.MemoryKept:
					stopReason = "memory kept"
				}
				fireCLILaptopHook(ctx, cmd, nil, client.HookInput{
					Event:   client.LaptopHookStop,
					Host:    h.Name,
					Session: client.HookSession(res.Session),
					Reason:  stopReason,
				})
				for _, ss := range res.Sessions {
					if ss.ID == res.Session.ID {
						continue
					}
					fireCLILaptopHook(ctx, cmd, nil, client.HookInput{
						Event:   client.LaptopHookStop,
						Host:    h.Name,
						Session: client.HookSession(ss),
						Reason:  stopReason,
					})
				}
				if asJSON {
					return printStopJSON(cmd, h.Name, res)
				}
				printStopText(cmd, h.Name, res)
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&keepMemory, "keep-memory", false, "save the microvm's memory to disk so attach or resume picks up running processes")
	addJSON(cmd, &asJSON)
	return cmd
}

func printStopJSON(cmd *cobra.Command, hostName string, res *client.StopResult) error {
	obj := sessionObject(hostName, res.Session)
	if len(res.Sessions) > 1 {
		list := make([]schema.SessionItem, 0, len(res.Sessions))
		for _, ss := range res.Sessions {
			list = append(list, mapSessionItem(hostName, ss))
		}
		obj.Sessions = list
	}
	return printJSONCmd(cmd, obj)
}

func printStopText(cmd *cobra.Command, hostName string, res *client.StopResult) {
	d := client.CleanSession(res.Session)
	switch {
	case res.AlreadyStopped && res.MemoryKept:
		say(cmd, "%s (%s) on %s is already stopped (memory kept).\n", d.Name, d.ID, hostName)
	case res.AlreadyStopped:
		say(cmd, "%s (%s) on %s is already stopped.\n", d.Name, d.ID, hostName)
	case res.MemoryDiscarded:
		say(cmd, "Discarded saved memory for %s (%s) on %s. Resume it with %s resume %s.\n",
			d.Name, d.ID, hostName, brand.Name, client.CommandTarget(hostName, res.Session.ID))
	case len(res.Sessions) > 1:
		primary := client.CleanSession(res.Sessions[0])
		if res.MemoryKept {
			say(cmd, "Stopped sandbox on %s with memory kept (%d sessions):\n", shown(hostName), len(res.Sessions))
		} else {
			say(cmd, "Stopped sandbox on %s (%d sessions):\n", shown(hostName), len(res.Sessions))
		}
		for _, ss := range res.Sessions {
			cs := client.CleanSession(ss)
			say(cmd, "  %s (%s)\n", cs.Name, cs.ID)
		}
		say(cmd, "Resume it with %s resume %s.\n", brand.Name, client.CommandTarget(hostName, primary.ID))
	case res.MemoryKept:
		say(cmd, "Stopped %s (%s) on %s with memory kept. Resume it with %s resume %s.\n",
			d.Name, d.ID, hostName, brand.Name, client.CommandTarget(hostName, res.Session.ID))
	default:
		say(cmd, "Stopped %s (%s) on %s. Resume it with %s resume %s.\n",
			d.Name, d.ID, hostName, brand.Name, client.CommandTarget(hostName, res.Session.ID))
	}
}
