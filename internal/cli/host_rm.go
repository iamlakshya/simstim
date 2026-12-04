package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/onboard"
	"github.com/iamlakshya/simstim/internal/schema"
)

func hostRmCmd() *cobra.Command {
	var opts hostRmOptions
	cmd := &cobra.Command{
		Use:   "rm <host>",
		Short: "Forget a host, purge it, or delete its created machine",
		Long: "Removes a host from hosts.toml and cleans up its generated SSH config and pinned\n" +
			"host key, listing any configured secrets to rotate. On a host made by `host create`,\n" +
			"at a terminal it asks whether to delete the machine too.\n\n" +
			"Pass --purge to remove everything " + brand.Name + " put on the host (sessions, units,\n" +
			"footprint changes and helper folders), check the home folder against its baseline,\n" +
			"and then forget the host. Pass --destroy to delete a created machine. Both ask for\n" +
			"the typed host name (or --confirm <host> when input is off) and refuse while a\n" +
			"session is working (or, for --purge, while unsaved work remains) unless --force.",
		Example: "  " + brand.Name + " host rm my-vps\n" +
			"  " + brand.Name + " host rm my-vps --purge --confirm my-vps\n" +
			"  " + brand.Name + " host rm my-vps --destroy --confirm my-vps",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if opts.asJSON {
				opts.result = &schema.HostRmResult{}
			}
			if err := rmHost(cmd.Context(), prompts(cmd), args[0], opts); err != nil {
				return err
			}
			if opts.asJSON {
				return printJSONCmd(cmd, *opts.result)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&opts.destroy, "destroy", false, "delete the machine that `host create` made, then forget the host")
	cmd.Flags().BoolVar(&opts.purge, "purge", false, "remove everything "+brand.Name+" put on the host, then forget it")
	addForce(cmd, &opts.force, "continue even while a session is working or has unsaved work (with --destroy or --purge)")
	addConfirm(cmd, &opts.confirm, "type the host's name here instead of at the prompt (with --destroy or --purge)")
	cmd.Flags().BoolVar(&opts.deleteLogins, "delete-logins", false, "delete agent login files on the host without asking (with --purge)")
	addRootStep(cmd, &opts.rootStep, "what to do with recorded root steps: run, print or skip (with --purge)")
	addJSON(cmd, &opts.asJSON)
	return cmd
}

func hostDestroyCmd() *cobra.Command {
	var force, yes bool
	cmd := &cobra.Command{
		Use:    "destroy <host>",
		Short:  "Delete a created host: its machine and every session on it",
		Hidden: true,
		Long: "Delete the machine behind a host, then forget the host. It asks first, and refuses while a\n" +
			"session is working unless you pass --force.",
		Example: "  " + brand.Name + " host destroy lima",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			warnOld(cmd, oldHostDestroy)
			return destroyHost(cmd.Context(), prompts(cmd), args[0], force, yes)
		},
	}
	addForce(cmd, &force, "destroy it even while a session is working")
	addYes(cmd, &yes, "do not ask first")
	return cmd
}

type hostRmOptions struct {
	destroy      bool
	purge        bool
	force        bool
	confirm      string
	deleteLogins bool
	rootStep     string
	viaDestroy   bool
	asJSON       bool
	result       *schema.HostRmResult
}

// destroyHost deletes the machine behind the host name and forgets the host.
// It implements the `host destroy` warned alias of `host rm --destroy`.
func destroyHost(ctx context.Context, p *prompter, name string, force, yes bool) error {
	opts := hostRmOptions{destroy: true, force: force, viaDestroy: true}
	if yes {
		opts.confirm = name
	}
	return rmHost(ctx, p, name, opts)
}

func rmHost(ctx context.Context, p *prompter, name string, opts hostRmOptions) error {
	req := engine.RemoveHostRequest{
		Host:         name,
		Op:           "host rm",
		Destroy:      opts.destroy,
		Purge:        opts.purge,
		Force:        opts.force,
		Confirm:      opts.confirm,
		DeleteLogins: opts.deleteLogins,
		RootStep:     opts.rootStep,
		Interactive:  p.on,
		ViaDestroy:   opts.viaDestroy,
	}
	res, err := appFromContext(ctx).engine.RemoveHost(ctx, req, hostRmObserver(p))
	if err != nil {
		added := recordRemovedHostChanges(p.changes(), res)
		if isCancel(err) {
			if added {
				return p.cancel()
			}
			return err
		}
		if engine.IsCancelled(err) {
			if len(p.changes().Lines()) > 0 {
				return p.cancel()
			}
			if stopped(ctx) {
				var se *client.StoppedError
				if errors.As(err, &se) {
					return err
				}
				return errInterrupted
			}
			return p.cancel()
		}
		return err
	}
	if opts.result != nil {
		*opts.result = res.ToSchema()
	}
	printHostRmResult(p.out, res)
	return nil
}

func recordRemovedHostChanges(log *onboard.Log, res engine.RemoveHostResult) bool {
	if log == nil {
		return false
	}
	before := len(log.Lines())
	if res.Destroyed {
		if res.Provider != "" && res.MachineID != "" {
			log.Add("deleted the %s machine %s", res.Provider, res.MachineID)
		} else if res.Host != "" {
			log.Add("deleted the machine for %s", res.Host)
		}
	}
	if res.Purged && before == len(log.Lines()) && res.Host != "" {
		log.Add("purged %s", res.Host)
	}
	if res.DeletedLogins && before == len(log.Lines()) && res.Host != "" {
		log.Add("deleted agent login files on %s", res.Host)
	}
	return len(log.Lines()) > before
}

func hostRmObserver(p *prompter) engine.Observer {
	base := p.observer()
	return engine.FuncObserver{
		OnStep: func(s engine.Step) {
			switch s.ID {
			case "host.rm.purge.removed", "host.rm.purge.logins.deleted", "host.rm.purge.root_step.done":
				if s.Message != "" {
					p.changes().Add("%s", s.Message)
				}
			}
			if p.out == nil || s.Message == "" {
				return
			}
			fmt.Fprintln(p.out, s.Message)
		},
		OnAsk: base.Ask,
	}
}

func printHostRmResult(out io.Writer, res engine.RemoveHostResult) {
	if out == nil {
		return
	}
	switch res.Action {
	case "forgot":
		fmt.Fprintf(out, "Forgot %s. Its sessions and the helper stay on the host.\n", res.Host)
		if res.MachineKept && res.Provider != "" {
			q := client.ShellQuote(res.Host)
			fmt.Fprintf(out, "Its %s machine %s is kept. Pass `--destroy --confirm %s` to delete it next time; now delete it with %s's own tools.\n",
				res.Provider, res.MachineID, q, res.Provider)
		}
		printRotateSecrets(out, res.Host, res.RotateSecrets)
	case "destroyed", "purged_and_destroyed":
		fmt.Fprintf(out, "Deleted the %s machine %s and forgot %s.\n", res.Provider, res.MachineID, res.Host)
		printRotateSecrets(out, res.Host, res.RotateSecrets)
	case "purged":
		printRotateSecrets(out, res.Host, res.RotateSecrets)
		fmt.Fprintf(out, "Purged and forgot %s.\n", res.Host)
	}
}
