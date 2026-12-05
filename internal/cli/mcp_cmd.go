package cli

import (
	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	internalmcp "github.com/iamlakshya/simstim/internal/mcp"
	"github.com/iamlakshya/simstim/internal/version"
)

func mcpCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "mcp",
		Short: "Serve the experimental MCP server over stdio",
		Long: "Serve the experimental Model Context Protocol (MCP) server over stdin and\n" +
			"stdout (nothing listens on a network port or Unix socket). Read tools return\n" +
			"typed JSON backed by the versioned schemas; write tools require explicit\n" +
			"confirmation arguments and never widen walls, policies or host trust.\n" +
			"Agent-written screen text is marked untrusted. See docs/how-to/mcp.md.",
		Example: "  " + brand.Name + " mcp",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ios := ioOf(cmd)
			srv := internalmcp.New(appFrom(cmd).engine, version.Version)
			return srv.Serve(cmd.Context(), ios.In, ios.Out)
		},
	}
}
