package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

// Test hooks for hidden secret input and TTY detection.
var (
	readSecretLine   = readHiddenLine
	secretStdinIsTTY func() bool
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
				Hint: fmt.Sprintf("Pipe the value on stdin: printf '%%s' \"$VALUE\" | %s secret set %s.", brand.Name, name),
				Code: "needs_input",
				Kind: client.KindNeedsAnswer,
			}
		}
		prompt := fmt.Sprintf("Enter value for %s: ", name)
		b, err := readSecretLine(cmd.Context(), ios.In, ios.ErrOut, prompt)
		if err != nil {
			if isCancel(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, err
			}
			var ue *client.UserError
			if errors.As(err, &ue) {
				return nil, err
			}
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
	return client.ReadSecretFromReaderContext(cmd.Context(), ios.In, name)
}

func finishSecretStore(cmd *cobra.Command, res client.KeychainResult, asJSON bool, extraNote string) error {
	rep := runConfigCheck(cmd)
	cfgPath := storeOf(cmd).AbbrevPath(res.Config)
	if asJSON {
		out := schema.SecretSetResult{
			V:        schema.Version,
			Name:     res.Name,
			Backend:  res.Backend,
			Service:  res.Service,
			Account:  res.Account,
			Command:  res.Command,
			Config:   cfgPath,
			ConfigOK: rep.OK,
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
		say(cmd, "Updated [secrets] in %s, but config check reported problems:\n", cfgPath)
		if err := printConfigCheck(cmd, rep); err != nil {
			return err
		}
		return silentError{code: 1}
	}
	say(cmd, "Updated [secrets] in %s (config check: ok).\n", cfgPath)
	if extraNote != "" {
		say(cmd, "%s", extraNote)
	}
	return nil
}
