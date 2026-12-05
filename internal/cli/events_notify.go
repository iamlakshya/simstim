package cli

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

// Test hooks for `events --follow --notify` and `--install`/`--uninstall`.
var (
	eventsNotifierFactory = func() (client.DesktopNotifier, error) {
		return client.NewSystemNotifier(runtime.GOOS, nil, nil)
	}
	eventsServiceInstall   = client.InstallNotifyService
	eventsServiceUninstall = client.UninstallNotifyService
)

func validateEventsOpts(cmd *cobra.Command, args []string, o eventsOpts) error {
	if o.install && o.uninstall {
		return &client.UserError{
			Msg:  "--install and --uninstall cannot go together",
			Hint: brand.Name + " events --follow --notify --install",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if (o.install || o.uninstall) && !o.notify {
		flag := "--install"
		if o.uninstall {
			flag = "--uninstall"
		}
		return &client.UserError{
			Msg:  flag + " needs --notify",
			Hint: brand.Name + " events --follow --notify " + flag,
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if !o.notify && (o.minTurnSet || cmd.Flags().Changed("presence-file")) {
		return &client.UserError{
			Msg:  "--min-turn and --presence-file apply only with --notify",
			Hint: brand.Name + " events --follow --notify",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if o.uninstall && len(args) > 0 {
		return &client.UserError{
			Msg:  "--uninstall takes no host or session target",
			Hint: brand.Name + " events --follow --notify --uninstall",
			Code: "bad_args",
			Kind: client.KindUsage,
		}
	}
	if o.uninstall && (o.minTurnSet || cmd.Flags().Changed("presence-file")) {
		return &client.UserError{
			Msg:  "--min-turn and --presence-file cannot be used with --uninstall",
			Hint: brand.Name + " events --follow --notify --uninstall",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if o.notify && !o.follow && !o.install && !o.uninstall {
		return &client.UserError{
			Msg:  "--notify needs --follow",
			Hint: brand.Name + " events --follow --notify",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if o.minTurn < 0 {
		return &client.UserError{
			Msg:  "--min-turn cannot be negative",
			Hint: brand.Name + " events --follow --notify --min-turn 1m",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	if (o.install || o.uninstall) && o.asJSON {
		return &client.UserError{
			Msg:  "--json is not supported with --install or --uninstall",
			Hint: brand.Name + " events --follow --notify --install",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	return nil
}

func runEventsNotify(cmd *cobra.Command, hosts []client.Host, sessionID string, singleHost bool, o eventsOpts) error {
	notifier, err := eventsNotifierFactory()
	if err != nil {
		return err
	}
	st := storeOf(cmd)
	presencePath := strings.TrimSpace(o.presenceFile)
	if presencePath == "" {
		presencePath = st.DefaultPresenceFile()
	}
	filter := client.NewNotifyFilter(client.NotifyFilterOptions{
		MinTurn:  o.minTurn,
		Attached: st.IsLocallyAttached,
		Present: func() bool {
			return client.PresenceFileActive(presencePath)
		},
	})

	var outMu sync.Mutex
	var notifyWarned bool
	ctx := cmd.Context()
	outW := ioOf(cmd).Out

	return appFrom(cmd).engine.WatchEventsReconnect(ctx, engine.ReconnectEventsRequest{
		Hosts:      hosts,
		Session:    sessionID,
		SingleHost: singleHost,
		AllowEmpty: true,
		OnEvent: func(ev api.WatchEvent) error {
			if noteMsg, ok := filter.Evaluate(ev); ok {
				if serr := notifier.Send(ctx, noteMsg); serr != nil {
					outMu.Lock()
					if !notifyWarned {
						notifyWarned = true
						note(cmd, "notify_failed", fmt.Sprintf("Warning: could not show desktop notification: %s.", shown(serr.Error())))
					}
					outMu.Unlock()
				}
			}
			outMu.Lock()
			var werr error
			if o.asJSON {
				werr = writeEventJSONLine(outW, ev)
			} else {
				_, werr = fmt.Fprintln(outW, formatEventLine(ev, localTimeZone()))
			}
			outMu.Unlock()
			if werr != nil {
				return fmt.Errorf("write event line: %w", werr)
			}
			return nil
		},
		OnError: func(host string, err error) {
			outMu.Lock()
			defer outMu.Unlock()
			note(cmd, "host_events_failed", fmt.Sprintf("Warning: event stream on %s dropped (%s); reconnecting.", shown(host), shown(err.Error())))
		},
	})
}

func runEventsNotifyInstall(cmd *cobra.Command, args []string, o eventsOpts) error {
	target := ""
	if len(args) == 1 {
		var err error
		target, err = validateEventsNotifyTarget(cmd, args[0])
		if err != nil {
			return err
		}
	}
	if _, err := eventsNotifierFactory(); err != nil {
		return err
	}
	res, err := eventsServiceInstall(cmd.Context(), client.NotifyServiceConfig{
		Store:        storeOf(cmd),
		Target:       target,
		MinTurn:      o.minTurn,
		MinTurnSet:   o.minTurnSet,
		PresenceFile: strings.TrimSpace(o.presenceFile),
	})
	if err != nil {
		return err
	}
	say(cmd, "Installed %s login notification service (%s) at %s.\n", res.Manager, res.Unit, res.Path)
	return nil
}

func validateEventsNotifyTarget(cmd *cobra.Command, raw string) (string, error) {
	target := strings.TrimSpace(raw)
	invalid := func() error {
		return &client.UserError{
			Msg:  fmt.Sprintf("invalid notification target %q", client.CleanLine(raw)),
			Hint: brand.Name + " events <host> --follow --notify --install",
			Code: "bad_address",
			Kind: client.KindUsage,
		}
	}
	if target == "" || strings.HasPrefix(target, "-") || strings.ContainsAny(target, "\t\r\n") || client.CleanLine(target) != target {
		return "", invalid()
	}
	parsed, err := engine.ParseSessionAddress(target)
	if err != nil {
		return "", invalid()
	}
	var hostPart string
	switch parsed.Kind {
	case engine.SessionAddressBare:
		hostPart = parsed.Ref
		if !client.ValidHostName(hostPart) {
			return "", invalid()
		}
	case engine.SessionAddressExplicit:
		hostPart = parsed.Host
		if !client.ValidHostName(hostPart) {
			return "", invalid()
		}
		sessPart := parsed.Ref
		if strings.Contains(sessPart, "/") || strings.HasPrefix(sessPart, "-") {
			return "", invalid()
		}
		if !api.ValidSessionID(sessPart) {
			if _, _, ok := api.CheckName(sessPart); !ok {
				return "", invalid()
			}
		}
		target = hostPart + "/" + sessPart
	default:
		return "", invalid()
	}
	if _, err := storeOf(cmd).FindHost(hostPart); err != nil {
		return "", err
	}
	return target, nil
}

func runEventsNotifyUninstall(cmd *cobra.Command) error {
	res, err := eventsServiceUninstall(cmd.Context(), client.NotifyServiceConfig{Store: storeOf(cmd)})
	if err != nil {
		return err
	}
	if res.Removed {
		say(cmd, "Removed %s login notification service (%s).\n", res.Manager, res.Unit)
		return nil
	}
	say(cmd, "No %s login notification service was installed at %s.\n", res.Manager, res.Path)
	return nil
}

func localTimeZone() *time.Location { return time.Local }
