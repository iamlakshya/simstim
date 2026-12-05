package e2b

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// The API key is found when needed and kept in memory only. It is never
// written, logged or sent to a host.

// cliConfigPath is where the E2B CLI keeps its login (packages/cli/src/user.ts).
func cliConfigPath() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(h, ".e2b", "config.json")
}

// cliKey reads the API key from the E2B CLI's login file, without changing
// it. Version 2 files keep it in projectApiKey, version 1 files in
// teamApiKey.
func cliKey(path string) string {
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var c struct {
		ProjectAPIKey string `json:"projectApiKey"`
		TeamAPIKey    string `json:"teamApiKey"`
	}
	if json.Unmarshal(b, &c) != nil {
		return ""
	}
	if c.ProjectAPIKey != "" {
		return c.ProjectAPIKey
	}
	return c.TeamAPIKey
}

// runTokenCommand runs the user's token command using client.SecretFromCommand.
func runTokenCommand(ctx context.Context, command string) (string, error) {
	return client.SecretFromCommand(ctx, command)
}

// apiKey finds the E2B API key: E2B_API_KEY, then the E2B CLI's login file,
// then the host's token command.
func apiKey(ctx context.Context, tokenCommand, cliPath string) (string, error) {
	if k := strings.TrimSpace(os.Getenv("E2B_API_KEY")); k != "" {
		return k, nil
	}
	if k := cliKey(cliPath); k != "" {
		return k, nil
	}
	if tokenCommand != "" {
		return runTokenCommand(ctx, tokenCommand)
	}
	return "", &client.UserError{
		Msg:  "no E2B API key: E2B_API_KEY is not set, the E2B CLI is not logged in, and the host has no token_command",
		Hint: "export E2B_API_KEY=… (or run `e2b auth login`, or pass --token-command to `" + brand.Name + " host create e2b`)",
		Code: "no_api_key",
	}
}

// KeyFound says where an API key would come from without a token command:
// "E2B_API_KEY", "the E2B CLI's login", or "" when there is none. It never
// returns the key itself. The guided setup uses it to say whether E2B can
// work on this computer.
func KeyFound() string {
	if strings.TrimSpace(os.Getenv("E2B_API_KEY")) != "" {
		return "E2B_API_KEY"
	}
	if cliKey(cliConfigPath()) != "" {
		return "the E2B CLI's login"
	}
	return ""
}
