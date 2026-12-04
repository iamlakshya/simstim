package cli

import (
	"context"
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

func hostAlertsCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "alerts <host>",
		Short: "Show where a host sends alerts, and the last deliveries",
		Long: "A host can tell you when a session needs you, finishes a long turn or fails, with the laptop shut.\n" +
			"It sends events to destinations you name: an ntfy topic, a webhook or a command on the host.\n" +
			"Nothing is sent until you name one. See docs/how-to/alerts.md.",
		Example: "  " + brand.Name + " host alerts my-vps\n" +
			"  " + brand.Name + " host alerts set my-vps --ntfy https://ntfy.sh/<your-topic>\n" +
			"  " + brand.Name + " host alerts test my-vps",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withHost(cmd.Context(), args[0], func(ctx context.Context, h client.Host, conn *client.Conn) error {
				info, err := conn.Alerts(ctx)
				if err != nil {
					return err
				}
				log, err := conn.AlertsLog(ctx, 5)
				if err != nil {
					return err
				}
				if asJSON {
					return printJSONCmd(cmd, schema.HostAlertsResult{
						V:      schema.Version,
						Alerts: mapAlertsInfo(info),
						Log:    mapAlertLogEntries(log),
					})
				}
				out := ioOf(cmd).Out
				printAlerts(out, h.Name, info)
				if len(log) > 0 {
					fmt.Fprintln(out, "\nLast deliveries:")
					printAlertLog(out, log)
				}
				return nil
			})
		},
	}
	addJSON(cmd, &asJSON)
	cmd.AddCommand(alertsSetCmd(), alertsTestCmd(), alertsLogCmd(), alertsOffCmd())
	return cmd
}

// withHost connects to a saved host and runs fn.
func withHost(ctx context.Context, name string, fn func(context.Context, client.Host, *client.Conn) error) error {
	h, err := client.StoreFromContext(ctx).FindHost(name)
	if err != nil {
		return err
	}
	return withDialedHost(ctx, h, fn)
}

func withDialedHost(ctx context.Context, h client.Host, fn func(context.Context, client.Host, *client.Conn) error) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	conn, err := client.Dial(ctx, h, true)
	if err != nil {
		return err
	}
	defer conn.Close()
	return fn(ctx, h, conn)
}

// hostSSHClickURLFunc resolves an ssh:// click link for an ntfy alert on a
// host. Tests may replace it.
var hostSSHClickURLFunc = client.SSHClickURL

type alertsSetFlags struct {
	ntfy, webhook, format, command, tokenCmd, click string
	events                                          []string
	delay, minTurn                                  time.Duration
	detail, add, usedOldTokenCmd, asJSON            bool
}

func alertsSetCmd() *cobra.Command {
	var f alertsSetFlags
	cmd := &cobra.Command{
		Use:   "set <host>",
		Short: "Choose where a host sends alerts, and which ones",
		Long: "Writes the host's alerts file (mode 0600). A destination flag replaces the file's destinations,\n" +
			"unless you add --add. With no destination flag, only the settings you give change.\n" +
			"--token-command runs a command here, such as a keychain read, and sends what it prints as the ntfy token.",
		Example: "  " + brand.Name + " host alerts set my-vps --ntfy https://ntfy.sh/<your-topic>\n" +
			"  " + brand.Name + " host alerts set my-vps --ntfy https://ntfy.example.com/agents \\\n" +
			"    --token-command 'security find-generic-password -s ntfy -w'\n" +
			"  " + brand.Name + " host alerts set my-vps --add --format slack --events failed,oom \\\n" +
			"    --webhook https://hooks.slack.com/services/…\n" +
			"  " + brand.Name + " host alerts set my-vps --add \\\n" +
			"    --command 'notify-send \"$" + brand.Env("SUMMARY") + "\"'\n" +
			"  " + brand.Name + " host alerts set my-vps --delay 30s --min-turn 5m",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if f.usedOldTokenCmd {
				warnOld(cmd, oldAlertsTokenCmd)
			}
			cfg, add, err := f.config(cmd)
			if err != nil {
				return err
			}
			h, err := storeOf(cmd).FindHost(args[0])
			if err != nil {
				return err
			}
			if err := applyNtfyClickFlag(cmd, h, f.click, &cfg); err != nil {
				return err
			}
			if err := client.CheckAlertGrant(h, cfg, f.tokenCmd != ""); err != nil {
				return err
			}
			if f.tokenCmd != "" {
				tok, err := client.SecretFromCommand(cmd.Context(), f.tokenCmd)
				if err != nil {
					return err
				}
				cfg.Destinations[0].Token = tok
			}
			return withDialedHost(cmd.Context(), h, func(ctx context.Context, h client.Host, conn *client.Conn) error {
				info, err := conn.SetAlerts(ctx, cfg, add)
				if err != nil {
					return err
				}
				if f.asJSON {
					return printJSONCmd(cmd, schema.HostAlertsSetResult{
						V:      schema.Version,
						Host:   h.Name,
						Added:  add,
						Alerts: mapAlertsInfo(info),
					})
				}
				printAlerts(ioOf(cmd).Out, h.Name, info)
				say(cmd, "\nSend a test alert with `%s host alerts test %s`.\n", brand.Name, h.Name)
				return nil
			})
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.ntfy, "ntfy", "", "send to this ntfy topic (https://ntfy.sh/<topic> or your own server)")
	fl.StringVar(&f.click, "click", "", `link opened when you tap an ntfy alert (such as ssh://user@host, "auto" to build ssh:// from SSH config, or "off" to omit)`)
	fl.StringVar(&f.webhook, "webhook", "", "POST to this web address")
	fl.StringVar(&f.format, "format", "", "the webhook's body: json (the event), slack, discord or otlp")
	fl.StringVar(&f.command, "command", "", "run this command line on the host, with the event on stdin and in the environment")
	addTokenCommand(cmd, &f.tokenCmd, "run this here and use its output as the ntfy token (it is never printed)")
	if oldAlertsTokenCmd != nil {
		addOldFlag(cmd, "token-command", "token-cmd", &f.usedOldTokenCmd, oldAlertsTokenCmd)
	}
	fl.StringSliceVar(&f.events, "events", nil, "the events to send: "+strings.Join(api.AlertEventNames(), ", "))
	fl.DurationVar(&f.delay, "delay", 0, "how long needs_input waits before it is sent (default 10s)")
	fl.DurationVar(&f.minTurn, "min-turn", 0, "the shortest turn that sends turn_done (default 1m)")
	fl.BoolVar(&f.detail, "detail", false, "add the agent's question to needs_input (it can hold code)")
	fl.BoolVar(&f.add, "add", false, "keep the host's destinations, and add this one")
	addJSON(cmd, &f.asJSON)
	return cmd
}

// config builds the alerts config the flags ask for, and whether it adds to
// the host's file rather than replacing it.
func (f *alertsSetFlags) config(cmd *cobra.Command) (client.AlertsConfig, bool, error) {
	var c client.AlertsConfig
	fl := cmd.Flags()
	if f.tokenCmd != "" && f.ntfy == "" {
		return c, false, &client.UserError{Msg: "--token-command needs --ntfy", Hint: "Give the ntfy topic with --ntfy.", Code: "missing_flag", Kind: client.KindUsage}
	}
	if fl.Changed("click") && f.ntfy == "" {
		return c, false, &client.UserError{Msg: "--click needs --ntfy", Hint: "Give the ntfy topic with --ntfy.", Code: "missing_flag", Kind: client.KindUsage}
	}
	if f.format != "" && f.webhook == "" {
		return c, false, &client.UserError{Msg: "--format needs --webhook", Hint: "Give the address with --webhook.", Code: "missing_flag", Kind: client.KindUsage}
	}
	if f.ntfy != "" {
		c.Destinations = append(c.Destinations, client.AlertDestination{Type: "ntfy", URL: f.ntfy})
	}
	if f.webhook != "" {
		c.Destinations = append(c.Destinations, client.AlertDestination{Type: "webhook", URL: f.webhook, Format: f.format})
	}
	if f.command != "" {
		c.Destinations = append(c.Destinations, client.AlertDestination{Type: "command", Run: f.command})
	}
	if fl.Changed("events") {
		events, err := parseNameList("--events", f.events, false, "Name one or more events, such as failed,oom.")
		if err != nil {
			return c, false, err
		}
		c.Events = events
	}
	if fl.Changed("delay") {
		c.Delay = f.delay.String()
	}
	if fl.Changed("min-turn") {
		c.MinTurn = f.minTurn.String()
	}
	if fl.Changed("detail") {
		c.Detail = &f.detail
	}
	if len(c.Destinations) == 0 && !fl.Changed("events") && !fl.Changed("delay") && !fl.Changed("min-turn") && !fl.Changed("detail") {
		return c, false, &client.UserError{Msg: "nothing to set", Hint: "Name a destination with --ntfy, --webhook or --command, or change --events, --delay, --min-turn or --detail.", Code: "nothing_to_set", Kind: client.KindUsage}
	}
	return c, f.add || len(c.Destinations) == 0, nil
}

func alertsTestCmd() *cobra.Command {
	var event string
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "test <host>",
		Short:   "Send a test alert to every destination now, and say what each did",
		Example: "  " + brand.Name + " host alerts test my-vps\n  " + brand.Name + " host alerts test my-vps --json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withHost(cmd.Context(), args[0], func(ctx context.Context, h client.Host, conn *client.Conn) error {
				res, err := conn.TestAlerts(ctx, event)
				if err != nil {
					return err
				}
				if asJSON {
					out := mapHostAlertsTestResult(h.Name, event, res)
					if err := printJSONCmd(cmd, out); err != nil {
						return err
					}
					if out.Failed > 0 {
						return silentError{code: 1}
					}
					return nil
				}
				say(cmd, "Sent a test alert from %s:\n", h.Name)
				failed := 0
				for _, r := range res {
					mark, what := "✓", fmt.Sprintf("%d ms", r.MS)
					if !r.OK {
						mark, what = "✕", r.Error
						failed++
					}
					say(cmd, "  %s %-8s %s  %s\n", mark, client.CleanLine(r.Type), client.CleanLine(r.Target), client.CleanLine(what))
				}
				if failed > 0 {
					return &client.UserError{Msg: fmt.Sprintf("%d of %d destinations did not get it", failed, len(res)),
						Hint: brand.Name + " host alerts log " + h.Name, Code: "delivery_failed"}
				}
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&event, "event", "test", "the kind of event to send, such as needs_input or failed")
	addJSON(cmd, &asJSON)
	return cmd
}

func alertsLogCmd() *cobra.Command {
	var n int
	var asJSON, usedOldLines bool
	cmd := &cobra.Command{
		Use:     "log <host>",
		Short:   "Show the host's last alert deliveries, and why any were not sent",
		Example: "  " + brand.Name + " host alerts log my-vps",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if usedOldLines {
				warnOld(cmd, oldAlertsLogShortN)
			}
			return withHost(cmd.Context(), args[0], func(ctx context.Context, h client.Host, conn *client.Conn) error {
				log, err := conn.AlertsLog(ctx, n)
				if err != nil {
					return err
				}
				if asJSON {
					return printJSONCmd(cmd, mapAlertLogItems(log))
				}
				if len(log) == 0 {
					say(cmd, "%s has sent no alerts yet.\n", h.Name)
					return nil
				}
				printAlertLog(ioOf(cmd).Out, log)
				return nil
			})
		},
	}
	cmd.Flags().IntVar(&n, "lines", 20, "how many lines to show")
	if oldAlertsLogShortN != nil {
		addOldShortFlag(cmd, "lines", "old-lines", "n", &usedOldLines, oldAlertsLogShortN)
	}
	addJSON(cmd, &asJSON)
	return cmd
}

func alertsOffCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "off <host>",
		Short:   "Turn alerts off on a host: remove its alerts file",
		Example: "  " + brand.Name + " host alerts off my-vps\n  " + brand.Name + " host alerts off my-vps --json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withHost(cmd.Context(), args[0], func(ctx context.Context, h client.Host, conn *client.Conn) error {
				removed, err := conn.AlertsOff(ctx)
				if err != nil {
					return err
				}
				if asJSON {
					return printJSONCmd(cmd, schema.HostAlertsOffResult{
						V:       schema.Version,
						Host:    h.Name,
						Removed: removed,
					})
				}
				if removed {
					say(cmd, "Alerts on %s are off: its alerts file is gone.\n", h.Name)
				} else {
					say(cmd, "Alerts on %s were already off.\n", h.Name)
				}
				return nil
			})
		},
	}
	addJSON(cmd, &asJSON)
	return cmd
}

// printAlerts shows a host's alerts file in the style of host doctor.
func printAlerts(w io.Writer, host string, info client.AlertsInfo) {
	info = cleanAlertsInfo(info) // the host's own text
	if !info.Exists {
		fmt.Fprintf(w, "Alerts on %s are off: there is no %s.\n", host, info.Path)
		fmt.Fprintf(w, "    Try: %s host alerts set %s --ntfy https://ntfy.sh/<your-topic>\n", brand.Name, host)
		return
	}
	if info.Error != "" {
		fmt.Fprintf(w, "Alerts on %s are off: %s cannot be used.\n", host, info.Path)
		fmt.Fprintf(w, "  ✕ %s\n", info.Error)
		if info.Hint != "" {
			fmt.Fprintf(w, "    Try: %s\n", info.Hint)
		}
	} else {
		fmt.Fprintf(w, "Alerts on %s are on (%s).\n", host, info.Path)
	}
	c := info.Config
	if c == nil {
		return
	}
	fmt.Fprintf(w, "  events   %s\n", strings.Join(c.Events, ", "))
	fmt.Fprintf(w, "  timing   needs_input waits %s · turn_done for turns of %s or more\n", c.Delay, c.MinTurn)
	fmt.Fprintf(w, "  privacy  detail %s · needs_input %s\n", onOff(c.Detail != nil && *c.Detail),
		map[bool]string{true: "stays quiet while you type", false: "is sent even while you type"}[c.QuietWhenTyping == nil || *c.QuietWhenTyping])
	if len(c.Destinations) == 0 {
		fmt.Fprintf(w, "  ✕ no destination\n    Try: %s host alerts set %s --add --ntfy https://ntfy.sh/<your-topic>\n", brand.Name, host)
	}
	for _, d := range c.Destinations {
		fmt.Fprintf(w, "  → %-8s %s%s\n", d.Type, destinationText(d), destinationNotes(d))
	}
}

func destinationText(d client.AlertDestination) string {
	if d.Type == "command" {
		return d.Run
	}
	return d.URL
}

func destinationNotes(d client.AlertDestination) string {
	var notes []string
	switch {
	case d.Token != "":
		notes = append(notes, "token set")
	case d.TokenFile != "":
		notes = append(notes, "token from "+d.TokenFile)
	}
	if d.Format != "" && d.Format != "json" {
		notes = append(notes, d.Format)
	}
	if d.Priority != "" {
		notes = append(notes, "priority "+d.Priority)
	}
	if d.Click != "" {
		notes = append(notes, "click "+d.Click)
	}
	if len(d.Headers) > 0 {
		notes = append(notes, fmt.Sprintf("%d headers", len(d.Headers)))
	}
	if len(d.Events) > 0 {
		notes = append(notes, "only "+strings.Join(d.Events, ", "))
	}
	if len(notes) == 0 {
		return ""
	}
	return "  (" + strings.Join(notes, ", ") + ")"
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// printAlertLog prints delivery log lines, oldest first, in local time.
func printAlertLog(w io.Writer, log []client.AlertLogEntry) {
	for _, e := range log {
		var result string
		switch {
		case e.Skipped != "":
			result = "not sent: " + e.Skipped
		case e.OK:
			result = fmt.Sprintf("✓ %s, %d ms", e.Type, e.MS)
		default:
			result = "✕ " + strings.TrimSpace(e.Type+" "+e.Error)
		}
		name := client.CleanLine(e.Session)
		if name == "" {
			name = "-"
		}
		fmt.Fprintf(w, "  %s  %-11s %-16s %s\n", e.Time.Local().Format("Jan 02 15:04:05"), client.CleanLine(e.Event), trunc(name, 16), client.CleanLine(result))
	}
}

// applyNtfyClickFlag resolves the optional Click URI on an ntfy destination.
// When --click is omitted, SSH hosts get an automatic ssh:// link built from
// `ssh -G` (skipping loopback addresses). Pass --click off to omit it.
func applyNtfyClickFlag(cmd *cobra.Command, h client.Host, raw string, cfg *client.AlertsConfig) error {
	if len(cfg.Destinations) == 0 || cfg.Destinations[0].Type != "ntfy" {
		return nil
	}
	changed := cmd.Flags().Changed("click")
	val := strings.TrimSpace(raw)
	if !changed {
		cfg.Destinations[0].Click = hostSSHClickURLFunc(cmd.Context(), h)
		return nil
	}
	switch strings.ToLower(val) {
	case "", "off", "none":
		cfg.Destinations[0].Click = ""
		return nil
	case "auto":
		link := hostSSHClickURLFunc(cmd.Context(), h)
		if link == "" {
			return &client.UserError{
				Msg:  fmt.Sprintf("cannot build an ssh:// link for %s from SSH config", h.Name),
				Hint: fmt.Sprintf("Pass --click ssh://user@host with the address your phone uses to reach %s.", h.Name),
				Code: "no_ssh_link",
				Kind: client.KindUsage,
			}
		}
		cfg.Destinations[0].Click = link
		return nil
	default:
		cfg.Destinations[0].Click = val
		return nil
	}
}
