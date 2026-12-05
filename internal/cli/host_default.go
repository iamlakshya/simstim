package cli

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func hostDefaultCmd() *cobra.Command {
	var clearDefault, asJSON bool
	cmd := &cobra.Command{
		Use:   "default [<host>|auto]",
		Short: "Show or choose the default host for new sessions",
		Long: "Shows or sets the default host in hosts.toml for `new`, `run` and the launcher.\n" +
			"Pass a saved non-shared host name, `auto` to pick a host from live room, or\n" +
			"--clear to unset it. " + client.DefaultHostEnv() + " overrides the saved default for a\n" +
			"single command or shell. A shared host cannot be the default.",
		Example: "  " + brand.Name + " host default\n" +
			"  " + brand.Name + " host default my-vps\n" +
			"  " + brand.Name + " host default auto\n" +
			"  " + brand.Name + " host default --clear",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runHostDefault(cmd, args, clearDefault, asJSON)
		},
	}
	cmd.Flags().BoolVar(&clearDefault, "clear", false, "clear the saved default host")
	addJSON(cmd, &asJSON)
	return cmd
}

func runHostDefault(cmd *cobra.Command, args []string, clearDefault, asJSON bool) error {
	if clearDefault && len(args) > 0 {
		return &client.UserError{
			Msg:  "--clear cannot be combined with a host name",
			Hint: brand.Name + " host default --clear",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if clearDefault {
		return clearHostDefault(cmd, asJSON)
	}
	if len(args) == 0 {
		return showHostDefault(cmd, asJSON)
	}
	return setHostDefault(cmd, strings.TrimSpace(args[0]), asJSON)
}

func clearHostDefault(cmd *cobra.Command, asJSON bool) error {
	if err := storeOf(cmd).SaveDefaultHost(cmd.Context(), ""); err != nil {
		return err
	}
	if asJSON {
		return printJSONCmd(cmd, schema.HostDefaultResult{V: schema.Version})
	}
	say(cmd, "Cleared the default host.\n")
	return nil
}

func showHostDefault(cmd *cobra.Command, asJSON bool) error {
	val, src, err := storeOf(cmd).EffectiveDefaultHost()
	if err != nil {
		return err
	}
	if asJSON {
		out := schema.HostDefaultResult{
			V:           schema.Version,
			DefaultHost: val,
			Source:      src,
		}
		if src == "env" {
			out.Env = client.DefaultHostEnv()
		}
		return printJSONCmd(cmd, out)
	}
	switch {
	case val == "":
		return outPrintf(cmd, "No default host set.\n")
	case src == "env":
		return outPrintf(cmd, "%s (from %s)\n", val, client.DefaultHostEnv())
	default:
		return outPrintf(cmd, "%s\n", val)
	}
}

func setHostDefault(cmd *cobra.Command, want string, asJSON bool) error {
	if want == "" {
		return &client.UserError{
			Msg:  "host name cannot be empty",
			Hint: "Pass a saved host name, auto, or --clear.",
			Code: "bad_value",
			Kind: client.KindUsage,
		}
	}
	if strings.EqualFold(want, client.HostAuto) {
		want = client.HostAuto
	}
	if err := storeOf(cmd).SaveDefaultHost(cmd.Context(), want); err != nil {
		return err
	}
	if asJSON {
		return printJSONCmd(cmd, schema.HostDefaultResult{
			V:           schema.Version,
			DefaultHost: want,
			Source:      "config",
		})
	}
	say(cmd, "Default host set to %s.\n", shown(want))
	return nil
}
