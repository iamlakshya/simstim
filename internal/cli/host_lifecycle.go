package cli

import (
	"context"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func hostProviderCmd(action, short, long string) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     action + " <host>",
		Short:   short,
		Long:    long,
		Example: "  " + brand.Name + " host " + action + " my-vps\n  " + brand.Name + " host " + action + " my-vps --json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			h, err := storeOf(cmd).FindHost(args[0])
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Minute)
			defer cancel()
			if asJSON {
				switch action {
				case "start":
					return hostStartJSON(ctx, h)
				case "stop":
					return hostStopJSON(ctx, h)
				default:
					return hostStatusJSON(ctx, h)
				}
			}
			if h.Machine != nil {
				return machineAction(ctx, h, action)
			}
			out, err := client.RunProvider(ctx, h, action)
			if err != nil {
				return err
			}
			if s := strings.TrimSpace(string(out)); s != "" {
				outPrintf(cmd, "%s\n", s)
			} else {
				say(cmd, "%s: %s done.\n", h.Name, action)
			}
			return nil
		},
	}
	addJSON(cmd, &asJSON)
	return cmd
}

func hostStartJSON(ctx context.Context, h client.Host) error {
	outW := ioFrom(ctx).Out
	if h.Machine != nil {
		if err := machineActionQuiet(ctx, h, "start"); err != nil {
			return err
		}
		return writeJSON(outW, schema.HostStartResult{
			V:        schema.Version,
			Host:     h.Name,
			Action:   "start",
			State:    client.MachineRunning,
			Provider: h.Machine.Provider,
			ID:       h.Machine.ID,
		})
	}
	out, err := client.RunProvider(ctx, h, "start")
	if err != nil {
		return err
	}
	return writeJSON(outW, schema.HostStartResult{
		V:      schema.Version,
		Host:   h.Name,
		Action: "start",
		Output: strings.TrimSpace(string(out)),
	})
}

func hostStopJSON(ctx context.Context, h client.Host) error {
	outW := ioFrom(ctx).Out
	if h.Machine != nil {
		if err := machineActionQuiet(ctx, h, "stop"); err != nil {
			return err
		}
		return writeJSON(outW, schema.HostStopResult{
			V:        schema.Version,
			Host:     h.Name,
			Action:   "stop",
			State:    client.MachineStopped,
			Provider: h.Machine.Provider,
			ID:       h.Machine.ID,
		})
	}
	out, err := client.RunProvider(ctx, h, "stop")
	if err != nil {
		return err
	}
	return writeJSON(outW, schema.HostStopResult{
		V:      schema.Version,
		Host:   h.Name,
		Action: "stop",
		Output: strings.TrimSpace(string(out)),
	})
}

// hostStatusJSON prints whether h runs, for scripts: the state of a machine
// that `host create` made, or what the provider script printed.
func hostStatusJSON(ctx context.Context, h client.Host) error {
	outW := ioFrom(ctx).Out
	if h.Machine != nil {
		lc, err := client.OpenMachineContext(ctx, h)
		if err != nil {
			return err
		}
		st, err := lc.Status(ctx)
		if err != nil {
			return err
		}
		return writeJSON(outW, schema.HostStatusResult{
			V:        schema.Version,
			Host:     h.Name,
			ID:       h.Machine.ID,
			Provider: h.Machine.Provider,
			State:    st,
		})
	}
	out, err := client.RunProvider(ctx, h, "status")
	if err != nil {
		return err
	}
	return writeJSON(outW, schema.HostStatusResult{
		V:      schema.Version,
		Host:   h.Name,
		Output: strings.TrimSpace(string(out)),
	})
}
