package cli

import (
	"context"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

// shell opens a shell session inside a session's sandbox (or on the host for
// unwalled sessions) (isolation spec 6.11).
func shellCmd() *cobra.Command {
	var createNew, detach, asJSON bool
	var name string
	cmd := &cobra.Command{
		Use:   "shell [<host>/<session>|-]",
		Short: "Open a shell inside a session's sandbox",
		Long: "Opens an interactive shell in the same sandbox as a session, sharing its files and\n" +
			"network policy. When a shell is already running in that sandbox, it attaches to the\n" +
			"newest one unless --new is set. On an unwalled session, it opens a host shell in\n" +
			"the same folder.",
		Example: "  " + brand.Name + " shell my-vps/auth-fix\n" +
			"  " + brand.Name + " shell my-vps/auth-fix --new --name tests\n" +
			"  " + brand.Name + " shell my-vps/auth-fix --detach --json",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := beforeAttach(cmd, asJSON, detach); err != nil {
				return err
			}
			if err := client.CheckSessionName(name); err != nil {
				return err
			}
			a, err := sessionArg(cmd, args, false)
			if err != nil {
				return err
			}
			return runShell(cmd, a, createNew, detach, asJSON, name)
		},
	}
	cmd.Flags().BoolVar(&createNew, "new", false, "start a new shell even when one is already running in the sandbox")
	addName(cmd, &name, "a name for the new shell session")
	addDetach(cmd, &detach, "start or pick the shell without attaching")
	addJSON(cmd, &asJSON)
	return cmd
}

func runShell(cmd *cobra.Command, a address, createNew, detach, asJSON bool, name string) error {
	var targetHost client.Host
	var sess *client.Session
	var created bool
	eng := appFrom(cmd).engine
	obs := sessionObserver(cmd)
	term := terminalInfo(cmd)
	err := a.open(cmd.Context(), cmd, func(ctx context.Context, f found) error {
		sctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		res, err := eng.OpenShellSession(sctx, engine.OpenShellRequest{
			Host:     f.host,
			Conn:     f.conn,
			Target:   *f.s,
			New:      createNew,
			Name:     name,
			Terminal: term,
		}, obs)
		if err != nil {
			return err
		}
		targetHost, sess, created = f.host, res.Session, res.Created
		return nil
	})
	if err != nil {
		return err
	}
	if !detach {
		return attach(cmd.Context(), targetHost, sess.ID, sess.Name)
	}
	if asJSON {
		obj := sessionObject(targetHost.Name, *sess)
		started := created
		obj.Started = &started
		return printJSONCmd(cmd, obj)
	}
	if created {
		say(cmd, "Started %s/%s (%s, %s).\n", shown(targetHost.Name), shown(sess.ID), shown(sess.Name), shown(sess.Agent))
	} else {
		say(cmd, "Using %s/%s (%s).\n", shown(targetHost.Name), shown(sess.ID), shown(sess.Name))
	}
	return nil
}
