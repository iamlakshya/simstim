package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// Test hooks for hidden password input and TTY detection.
var (
	readSecretPassword = term.ReadPassword
	secretStdinIsTTY   func() bool
)

func secretCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "secret",
		Short: "Store secrets in your OS keychain and wire them into config.toml",
		Example: "  " + brand.Name + " secret set ANTHROPIC_API_KEY\n" +
			"  " + brand.Name + " secret set CLAUDE_CODE_OAUTH_TOKEN",
	}
	cmd.AddCommand(secretSetCmd())
	return cmd
}

func secretSetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "set <name>",
		Short: "Store a secret in your OS keychain and configure [secrets]",
		Long: "Reads a secret value from a hidden prompt (or standard input when piped),\n" +
			"stores it in your OS keychain (Keychain on macOS, Secret Service via\n" +
			"secret-tool on Linux), writes the matching lookup command under [secrets]\n" +
			"in config.toml, and checks the configuration.\n\n" +
			"The value is never written to config.toml, hosts.toml, logs or any host.",
		Example: "  " + brand.Name + " secret set ANTHROPIC_API_KEY\n" +
			"  " + brand.Name + " secret set GITHUB_TOKEN --json   # read from stdin and print JSON",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSecretSet(cmd, args[0], asJSON)
		},
	}
	addJSON(cmd, &asJSON)
	return cmd
}

func runSecretSet(cmd *cobra.Command, rawName string, asJSON bool) error {
	name := strings.TrimSpace(rawName)
	if !client.ValidSecretName(name) {
		return &client.UserError{
			Msg:  fmt.Sprintf("%q cannot name a secret", rawName),
			Hint: "Use letters, digits and underscores, as in ANTHROPIC_API_KEY.",
			Code: "bad_secret",
			Kind: client.KindUsage,
		}
	}
	val, err := readSecretValue(cmd, name)
	if err != nil {
		return err
	}
	defer clear(val)

	res, err := client.StoreAndConfigureSecret(cmd.Context(), name, val)
	if err != nil {
		return err
	}
	return finishSecretStore(cmd, res, asJSON, "")
}

func readSecretValue(cmd *cobra.Command, name string) ([]byte, error) {
	ios := ioOf(cmd)
	isTTY := ios.IsInTTY()
	if secretStdinIsTTY != nil {
		isTTY = secretStdinIsTTY()
	}
	if isTTY {
		if inputOff(cmd) {
			return nil, &client.UserError{
				Msg:  fmt.Sprintf("secret set %s needs a value on standard input when input is off", name),
				Hint: fmt.Sprintf("Pipe the value on stdin: printf '%%s' \"$VALUE\" | %s secret set %s", brand.Name, name),
				Code: "needs_input",
				Kind: client.KindNeedsAnswer,
			}
		}
		fmt.Fprintf(ios.ErrOut, "Enter value for %s: ", name)
		fd := -1
		if f := ios.InFile(); f != nil {
			fd = int(f.Fd())
		}
		b, err := readSecretPassword(fd)
		fmt.Fprintln(ios.ErrOut)
		if err != nil {
			return nil, &client.UserError{
				Msg:  "could not read value for " + name,
				Hint: fmt.Sprintf("Try again in a terminal, or pipe the value on stdin to %s secret set %s.", brand.Name, name),
				Code: "read_failed",
			}
		}
		b = client.TrimSecretLineBreak(b)
		if err := client.ValidateSecretNameAndValue(name, b); err != nil {
			clear(b)
			return nil, err
		}
		return b, nil
	}
	return client.ReadSecretFromReader(ios.In, name)
}

func finishSecretStore(cmd *cobra.Command, res client.KeychainResult, asJSON bool, extraNote string) error {
	rep := runConfigCheck(cmd)
	if asJSON {
		out := map[string]any{
			"name":      res.Name,
			"backend":   res.Backend,
			"service":   res.Service,
			"account":   res.Account,
			"command":   res.Command,
			"config":    client.AbbrevPath(res.Config),
			"config_ok": rep.OK,
		}
		if err := printJSONCmd(cmd, out); err != nil {
			return err
		}
		if !rep.OK {
			return silentError{code: 1}
		}
		return nil
	}
	say(cmd, "Stored %s in your OS keychain (%s).\n", res.Name, res.Backend)
	if !rep.OK {
		say(cmd, "Updated [secrets] in %s, but config check reported problems:\n", client.AbbrevPath(res.Config))
		printConfigCheck(cmd, rep)
		return silentError{code: 1}
	}
	say(cmd, "Updated [secrets] in %s (config check: ok).\n", client.AbbrevPath(res.Config))
	if extraNote != "" {
		say(cmd, "%s", extraNote)
	}
	return nil
}
