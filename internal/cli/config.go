package cli

import (
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/keymap"
)

func configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Show and check the configuration",
		Example: "  " + brand.Name + " config check\n" +
			"  " + brand.Name + " config path\n" +
			"  " + brand.Name + " config keymap",
	}
	var asJSON bool
	keymapCmd := &cobra.Command{
		Use:   "keymap",
		Short: "Print the launcher's commands and their keys",
		Long:  "Prints the launcher's commands and the keys in effect. Rebind a key under [keymap] in config.toml.",
		Example: "  " + brand.Name + " config keymap\n" +
			"  " + brand.Name + " config keymap --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s := storeOf(cmd).LoadSettings()
			if _, ok := s.Keymap["session: preview"]; ok {
				warnOld(cmd, oldKeymapPreview)
			}
			entries := keymap.Resolve(s.Keymap)
			if asJSON {
				return printJSONCmd(cmd, mapKeymapEntries(entries))
			}
			for _, e := range entries {
				keys := strings.Join(e.Keys, ", ")
				if keys == "" {
					keys = "(palette only)"
				}
				if err := outPrintf(cmd, "%-32s %s\n", e.Command, keys); err != nil {
					return err
				}
			}
			return nil
		},
	}
	addJSON(keymapCmd, &asJSON)
	var pathJSON bool
	pathCmd := &cobra.Command{
		Use:     "path",
		Short:   "Print where the configuration lives",
		Example: "  " + brand.Name + " config path\n  " + brand.Name + " config path --json",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir := storeOf(cmd).ConfigDir()
			if pathJSON {
				return printJSONCmd(cmd, mapConfigPathResult(dir))
			}
			if err := outPrintln(cmd, filepath.Join(dir, "config.toml")); err != nil {
				return err
			}
			return outPrintln(cmd, filepath.Join(dir, "hosts.toml"))
		},
	}
	addJSON(pathCmd, &pathJSON)
	cmd.AddCommand(configCheckCmd(), keymapCmd, pathCmd)
	return cmd
}
