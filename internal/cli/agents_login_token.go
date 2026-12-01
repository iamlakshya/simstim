package cli

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// tokenLoginRunner runs the local token-minting command and returns the
// captured secret bytes. Tests replace it.
var tokenLoginRunner = client.RunTokenLogin

// tokenLoginTerminal reports whether the local interactive token login has a
// terminal and input is enabled. Tests may replace it.
var tokenLoginTerminal = secretTerminal

func runAgentTokenLogin(cmd *cobra.Command, args []string, hostName string) error {
	a, err := findAgent(args[0], loginKinds())
	if err != nil {
		return err
	}
	if len(args) > 1 || hostName != "" {
		return &client.UserError{
			Msg:  "--token runs on this machine and takes no host",
			Hint: fmt.Sprintf("%s agents login %s --token", brand.Name, a.Kind),
			Code: "flags_conflict",
			Kind: client.KindUsage,
		}
	}
	if a.Setup == nil || a.Setup.TokenLogin == nil || len(a.Setup.TokenLogin.Command) == 0 {
		return &client.UserError{
			Msg:  a.Kind + " does not support --token login",
			Hint: fmt.Sprintf("Run %s agents login %s <host>, or store a key with %s secret set <NAME>.", brand.Name, a.Kind, brand.Name),
			Code: "no_token_login",
			Kind: client.KindUsage,
		}
	}
	tl := a.Setup.TokenLogin
	if !tokenLoginTerminal(cmd) {
		code := "no_terminal"
		kind := client.KindUsage
		if inputOff(cmd) {
			code = "needs_terminal"
			kind = client.KindNeedsAnswer
		}
		return &client.UserError{
			Msg:  "agents login --token needs an interactive terminal to run " + strings.Join(tl.Command, " "),
			Hint: fmt.Sprintf("Run %s agents login %s --token in a terminal, or pipe an existing token to %s secret set %s.", brand.Name, a.Kind, brand.Name, tl.SecretEnv),
			Code: code,
			Kind: kind,
		}
	}
	return captureAndStoreAgentToken(cmd, a, tl)
}

func captureAndStoreAgentToken(cmd *cobra.Command, a agents.Agent, tl *agents.TokenLogin) error {
	cmdLine := strings.Join(tl.Command, " ")
	say(cmd, "Running `%s` on this machine. The token will be captured and hidden from your terminal.\n", cmdLine)
	ios := ioOf(cmd)
	tok, err := tokenLoginRunner(cmd.Context(), tl.Command, tl.TokenPrefix, ios.In, ios.ErrOut)
	if err != nil {
		var execErr *exec.Error
		if errors.As(err, &execErr) {
			return &client.UserError{
				Msg:  a.Title + " is not installed on this machine",
				Hint: fmt.Sprintf("Install %s (%s), or store an existing token with %s secret set %s.", a.Title, a.Setup.Source, brand.Name, tl.SecretEnv),
				Code: "command_not_found",
			}
		}
		return err
	}
	defer clear(tok)

	res, err := client.StoreAndConfigureSecret(cmd.Context(), tl.SecretEnv, tok)
	if err != nil {
		return err
	}
	note := fmt.Sprintf("Walled %s sessions will bind %s automatically.\n", a.Title, tl.SecretEnv)
	return finishSecretStore(cmd, res, false, note)
}
