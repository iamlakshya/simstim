package client

import (
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

// RepoOrigin returns the canonical origin name (host/owner/repo, without scheme
// or .git) for the git repository containing dir.
func RepoOrigin(ctx context.Context, dir string) (string, error) {
	if dir == "" {
		dir = "."
	}
	out, err := exec.CommandContext(ctx, "git", "-C", dir, "remote", "get-url", "origin").Output()
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", &UserError{
			Msg:  "this folder has no git origin remote",
			Hint: "Pass --repo <host>/<owner>/<repo> explicitly.",
			Code: "no_repo_origin",
			Kind: KindUsage,
		}
	}
	norm := NormalizeRepoOrigin(string(out))
	if norm == "" {
		return "", &UserError{
			Msg:  fmt.Sprintf("cannot read repository name from origin %q", strings.TrimSpace(string(out))),
			Hint: "Pass --repo <host>/<owner>/<repo> explicitly.",
			Code: "no_repo_origin",
			Kind: KindUsage,
		}
	}
	return norm, nil
}

// NormalizeRepoOrigin strips scheme, userinfo, scp colon and .git suffix from a
// git remote URL so it matches [repos."<name>"] keys in config.toml.
func NormalizeRepoOrigin(raw string) string {
	return api.NormalizeRepoOrigin(raw)
}
