package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

func waitCmd() *cobra.Command {
	var until string
	var timeout time.Duration
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "wait [<host>/<session>|-] --until <state>",
		Short: "Wait until a session reaches a state",
		Long: "Waits for one session to reach idle, needs_input, ended or running using the host's\n" +
			"live event stream, without polling. Exits with 0 when the state is reached, 124 when\n" +
			"--timeout runs out, and 3 if the session does not exist or is removed while waiting.\n" +
			"Without a session, and at a terminal, lets you pick one from a list.",
		Example: "  " + brand.Name + " wait my-vps/auth-fix --until idle\n" +
			"  " + brand.Name + " wait my-vps/auth-fix --until needs_input --timeout 10m\n" +
			"  " + brand.Name + " wait auth-fix --until ended --json\n" +
			"  " + brand.Name + " wait - --until running",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runWait(cmd, args, until, timeout, asJSON)
		},
	}
	cmd.Flags().StringVar(&until, "until", "", "state to wait for: idle, needs_input, ended or running")
	addTimeout(cmd, &timeout, client.DefaultWaitTimeout, "limit how long to wait (0 disables the limit)")
	addJSON(cmd, &asJSON)
	return cmd
}

func sendCmd() *cobra.Command {
	var noEnter, asJSON bool
	var waitFor string
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "send <host>/<session> <text>",
		Short: "Type text into a session without attaching, then press Enter",
		Long: "Types text into a running session without attaching, then presses Enter unless\n" +
			"--no-enter is set. With --wait, waits for the session to reach idle, needs_input,\n" +
			"ended or running after sending, exiting with 124 on --timeout or 3 if the session\n" +
			"is removed while waiting.",
		Example: "  " + brand.Name + " send my-vps/auth-fix \"run the tests and fix what fails\"\n" +
			"  " + brand.Name + " send my-vps/auth-fix \"run the tests\" --wait idle\n" +
			"  " + brand.Name + " send my-vps/auth-fix \"run the tests\" --wait idle --timeout 15m --json",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSend(cmd, args, noEnter, waitFor, timeout, asJSON)
		},
	}
	cmd.Flags().BoolVar(&noEnter, "no-enter", false, "do not press Enter after the text")
	cmd.Flags().StringVar(&waitFor, "wait", "", "wait after sending until the session reaches: idle, needs_input, ended or running")
	addTimeout(cmd, &timeout, client.DefaultWaitTimeout, "limit how long --wait may wait (0 disables the limit)")
	addJSON(cmd, &asJSON)
	return cmd
}

func runWait(cmd *cobra.Command, args []string, rawUntil string, timeout time.Duration, asJSON bool) error {
	if strings.TrimSpace(rawUntil) == "" {
		return &client.UserError{
			Msg:  "wait needs --until <state>",
			Hint: brand.Name + " wait <host>/<session> --until idle",
			Code: "missing_flag",
			Kind: client.KindUsage,
		}
	}
	target, err := client.ParseWaitTarget(rawUntil, "--until")
	if err != nil {
		return err
	}
	if err := validateWaitTimeout(timeout); err != nil {
		return err
	}
	a, err := sessionArg(cmd, args, false)
	if err != nil {
		return err
	}
	return a.open(cmd.Context(), cmd, func(ctx context.Context, f found) error {
		reached, err := client.WaitSession(ctx, f.host, f.conn, f.s.ID, client.WaitOptions{
			Target:  target,
			Timeout: timeout,
			Initial: f.s,
		})
		if err != nil {
			return err
		}
		return printWaitResult(cmd, f.host.Name, reached, asJSON)
	})
}

func runSend(cmd *cobra.Command, args []string, noEnter bool, rawWait string, timeout time.Duration, asJSON bool) error {
	var target string
	if cmd.Flags().Changed("wait") || strings.TrimSpace(rawWait) != "" {
		var err error
		target, err = client.ParseWaitTarget(rawWait, "--wait")
		if err != nil {
			return err
		}
		if err := validateWaitTimeout(timeout); err != nil {
			return err
		}
	} else if cmd.Flags().Changed("timeout") {
		return &client.UserError{
			Msg:  "--timeout needs --wait",
			Hint: brand.Name + " send <host>/<session> <text> --wait idle --timeout 10m",
			Code: "missing_flag",
			Kind: client.KindUsage,
		}
	}

	return withSession(cmd, args[0], func(ctx context.Context, h client.Host, conn *client.Conn, s *client.Session) error {
		if target == "" {
			if err := conn.SendText(ctx, s.ID, args[1], !noEnter); err != nil {
				return err
			}
			if asJSON {
				return printJSONCmd(cmd, sessionObject(h.Name, *s))
			}
			say(cmd, "Sent to %s on %s.\n", shown(nameOf(*s)), shown(h.Name))
			return nil
		}
		reached, err := client.WaitSession(ctx, h, conn, s.ID, client.WaitOptions{
			Target:    target,
			Timeout:   timeout,
			AfterSend: true,
			Initial:   s,
			BeforeWait: func(bctx context.Context) error {
				if err := conn.SendText(bctx, s.ID, args[1], !noEnter); err != nil {
					return err
				}
				if !asJSON {
					say(cmd, "Sent to %s on %s.\n", shown(nameOf(*s)), shown(h.Name))
				}
				return nil
			},
		})
		if err != nil {
			return err
		}
		return printWaitResult(cmd, h.Name, reached, asJSON)
	})
}

func validateWaitTimeout(d time.Duration) error {
	if d < 0 {
		return &client.UserError{
			Msg:  fmt.Sprintf("--timeout must be zero or positive, not %s", d),
			Hint: "Pass a duration such as 5m or 30m, or 0 for no limit.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	return nil
}

func printWaitResult(cmd *cobra.Command, hostName string, s client.Session, asJSON bool) error {
	if asJSON {
		return printJSONCmd(cmd, sessionObject(hostName, s))
	}
	outPrintf(cmd, "%s\n", formatWaitReached(hostName, s))
	return nil
}

func formatWaitReached(hostName string, s client.Session) string {
	who := fmt.Sprintf("%s on %s", shown(nameOf(s)), shown(hostName))
	switch s.State {
	case api.StateExited, api.StateErrored:
		if s.Signal != "" {
			return fmt.Sprintf("%s ended (signal %s).", who, shown(s.Signal))
		}
		if s.ExitCode != nil {
			return fmt.Sprintf("%s ended (exit code %d).", who, *s.ExitCode)
		}
		return fmt.Sprintf("%s is %s.", who, shown(s.State))
	case api.StateStopped:
		return who + " is stopped."
	case api.StateLost:
		return who + " is lost."
	default:
		if src := shown(s.Source); src != "" {
			return fmt.Sprintf("%s is %s (%s).", who, shown(s.State), src)
		}
		return fmt.Sprintf("%s is %s.", who, shown(s.State))
	}
}
