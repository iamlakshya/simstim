package cli

import (
	"fmt"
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
	if err := client.SaveDefaultHost(cmd.Context(), ""); err != nil {
		return err
	}
	if asJSON {
		return printJSONCmd(cmd, schema.HostDefaultResult{V: schema.Version})
	}
	say(cmd, "Cleared the default host.\n")
	return nil
}

func showHostDefault(cmd *cobra.Command, asJSON bool) error {
	val, src, err := client.EffectiveDefaultHost()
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
		outPrintf(cmd, "No default host set.\n")
	case src == "env":
		outPrintf(cmd, "%s (from %s)\n", val, client.DefaultHostEnv())
	default:
		outPrintf(cmd, "%s\n", val)
	}
	return nil
}

func setHostDefault(cmd *cobra.Command, want string, asJSON bool) error {
	if strings.EqualFold(want, client.HostAuto) {
		want = client.HostAuto
	}
	if err := client.SaveDefaultHost(cmd.Context(), want); err != nil {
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

func validateHostsDefault(abbrev, def string, hosts []client.Host, ins *client.TOMLInspection) []configFinding {
	v := strings.TrimSpace(def)
	if v == "" || strings.EqualFold(v, client.HostAuto) {
		return nil
	}
	pos := ins.Pos("default")
	if !client.ValidHostName(v) {
		return []configFinding{badDefaultFinding(abbrev, pos, fmt.Sprintf("default %q cannot name a host", v), nil)}
	}
	names := make([]string, 0, len(hosts))
	for _, h := range hosts {
		names = append(names, h.Name)
		if h.Name != v {
			continue
		}
		if client.IsSharedHost(h) {
			return []configFinding{badDefaultFinding(abbrev, pos, fmt.Sprintf("default host %q is a shared host, so it cannot be the default", h.Name), nil)}
		}
		return nil
	}
	return []configFinding{badDefaultFinding(abbrev, pos, fmt.Sprintf("default host %q is not a saved host", v), suggestFromStrings(v, names))}
}

func badDefaultFinding(abbrev string, pos client.ConfigPos, msg string, suggestions []string) configFinding {
	return configFinding{
		Path:        abbrev,
		Line:        pos.Line,
		Column:      pos.Column,
		Severity:    "error",
		Code:        "bad_value",
		Message:     msg,
		Suggestions: suggestions,
	}
}
