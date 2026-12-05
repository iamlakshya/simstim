package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
	"github.com/iamlakshya/simstim/internal/stdioapi"
	"github.com/iamlakshya/simstim/internal/version"
)

func apiCmd() *cobra.Command {
	var stdio bool
	cmd := &cobra.Command{
		Use:   "api",
		Short: "Inspect schemas or serve the experimental stdio JSON-RPC API",
		Long: "Inspect Draft 2020-12 JSON Schemas with `api schema`, or pass --stdio to serve the\n" +
			"experimental newline-delimited JSON-RPC 2.0 API over stdin and stdout (nothing listens\n" +
			"on a network port or Unix socket). Call `api.discover` first to list supported methods\n" +
			"and schema versions. See docs/how-to/stdio-api.md.",
		Example: "  " + brand.Name + " api schema\n" +
			"  " + brand.Name + " api schema session\n" +
			"  " + brand.Name + " api --stdio",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !stdio {
				return cmd.Help()
			}
			ios := ioOf(cmd)
			srv := stdioapi.New(appFrom(cmd).engine, version.Version, version.Protocol)
			return srv.Serve(cmd.Context(), ios.In, ios.Out)
		},
	}
	cmd.Flags().BoolVar(&stdio, "stdio", false, "serve the experimental newline-delimited JSON-RPC 2.0 API on stdin and stdout")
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
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAPISchema(cmd, args, all, asJSON)
		},
	}
	addAll(cmd, &all, "print every JSON Schema document in one JSON object")
	addJSON(cmd, &asJSON)
	return cmd
}

func runAPISchema(cmd *cobra.Command, args []string, all, asJSON bool) error {
	if all && len(args) > 0 {
		return &client.UserError{
			Msg:  "--all cannot be used with a schema name",
			Hint: brand.Name + " api schema --all",
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if len(args) == 1 {
		return printSingleSchema(cmd, args[0])
	}
	if all {
		return printAllSchemas(cmd)
	}
	if asJSON {
		return printJSONCmd(cmd, schema.Catalog())
	}
	return printSchemaTable(cmd)
}

func printSingleSchema(cmd *cobra.Command, name string) error {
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
	if _, err := ioOf(cmd).Out.Write(jsonSafe(raw)); err != nil {
		return fmt.Errorf("write schema JSON: %w", err)
	}
	return nil
}

func printAllSchemas(cmd *cobra.Command) error {
	all, err := schema.GenerateAll()
	if err != nil {
		return err
	}
	return printJSONCmd(cmd, schema.SchemaBundle{
		V:       schema.Version,
		Schemas: all,
	})
}

func printSchemaTable(cmd *cobra.Command) error {
	reg := schema.Registry()
	nameW := len("SCHEMA")
	for _, e := range reg {
		nameW = max(nameW, len(e.Name))
	}
	if err := outPrintf(cmd, "%-*s  %-3s  %-12s  %-12s  %s\n", nameW, "SCHEMA", "V", "TIER", "SHAPE", "COMMANDS"); err != nil {
		return err
	}
	for _, e := range reg {
		if err := outPrintf(cmd, "%-*s  v%-2d  %-12s  %-12s  %s\n",
			nameW, e.Name, e.Version, e.Tier, e.TopLevel, strings.Join(e.Commands, ", ")); err != nil {
			return err
		}
	}
	return nil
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
