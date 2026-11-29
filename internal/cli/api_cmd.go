package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func apiCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "api",
		Short: "Inspect machine-readable output schemas",
		Example: "  " + brand.Name + " api schema\n" +
			"  " + brand.Name + " api schema session",
	}
	cmd.AddCommand(apiSchemaCmd())
	return cmd
}

func apiSchemaCmd() *cobra.Command {
	var all, asJSON bool
	cmd := &cobra.Command{
		Use:   "schema [<schema>]",
		Short: "Print JSON Schemas for machine-readable command output",
		Long: "Lists every registered schema (for --json command output and exec contracts such as\n" +
			"provider scripts and alert events), or prints the Draft 2020-12 JSON Schema for one\n" +
			"named shape. With --json and no schema name, prints the versioned schema catalogue.\n" +
			"With --all, prints every JSON Schema document keyed by name.",
		Example: "  " + brand.Name + " api schema\n" +
			"  " + brand.Name + " api schema --json\n" +
			"  " + brand.Name + " api schema session\n" +
			"  " + brand.Name + " api schema --all --json",
		Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return runAPISchema(args, all, asJSON)
		},
	}
	addAll(cmd, &all, "print every JSON Schema document in one JSON object")
	addJSON(cmd, &asJSON)
	return cmd
}

func runAPISchema(args []string, all, asJSON bool) error {
	if all && len(args) > 0 {
		return &client.UserError{
			Msg:  "--all cannot be used with a schema name",
			Hint: brand.Name + " api schema --all",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if len(args) == 1 {
		return printSingleSchema(args[0])
	}
	if all {
		return printAllSchemas()
	}
	if asJSON {
		return printJSON(schema.Catalog())
	}
	printSchemaTable()
	return nil
}

func printSingleSchema(name string) error {
	if _, ok := schema.Lookup(name); !ok {
		return &client.UnknownNameError{
			UserError: &client.UserError{
				Msg:  fmt.Sprintf("there is no schema called %q", name),
				Hint: brand.Name + " api schema",
				Code: "schema_not_found",
				Kind: client.KindNotFound,
			},
			Name:  name,
			Known: schema.Names(),
		}
	}
	s, err := schema.Generate(name)
	if err != nil {
		return err
	}
	raw, err := schema.Marshal(s)
	if err != nil {
		return err
	}
	if _, err := os.Stdout.Write(jsonSafe(raw)); err != nil {
		return fmt.Errorf("write schema JSON: %w", err)
	}
	return nil
}

func printAllSchemas() error {
	all, err := schema.GenerateAll()
	if err != nil {
		return err
	}
	return printJSON(schema.SchemaBundle{
		V:       schema.Version,
		Schemas: all,
	})
}

func printSchemaTable() {
	reg := schema.Registry()
	nameW := len("SCHEMA")
	for _, e := range reg {
		nameW = max(nameW, len(e.Name))
	}
	printf("%-*s  %-3s  %-12s  %-12s  %s\n", nameW, "SCHEMA", "V", "TIER", "SHAPE", "COMMANDS")
	for _, e := range reg {
		printf("%-*s  v%-2d  %-12s  %-12s  %s\n",
			nameW, e.Name, e.Version, e.Tier, e.TopLevel, strings.Join(e.Commands, ", "))
	}
}

func completeSchemas(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) != 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var out []string
	for _, e := range schema.Registry() {
		if strings.HasPrefix(e.Name, toComplete) {
			out = append(out, e.Name+"\t"+e.Summary)
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}
