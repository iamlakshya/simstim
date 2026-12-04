package client

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

// RepoOrigin returns the canonical origin name (host/owner/repo, without scheme
// or .git) for the git repository containing dir.
func RepoOrigin(ctx context.Context, dir string) (string, error) {
	origin, raw, absent, err := repoOriginDetailed(ctx, dir)
	if err != nil {
		return "", err
	}
	if absent {
		if raw != "" {
			return "", &UserError{
				Msg:  fmt.Sprintf("cannot read repository name from origin %q", raw),
				Hint: "Pass --repo <host>/<owner>/<repo> explicitly.",
				Code: "no_repo_origin",
				Kind: KindUsage,
			}
		}
		return "", &UserError{
			Msg:  "this folder has no git origin remote",
			Hint: "Pass --repo <host>/<owner>/<repo> explicitly.",
			Code: "no_repo_origin",
			Kind: KindUsage,
		}
	}
	return origin, nil
}

func repoOriginDetailed(ctx context.Context, dir string) (origin, raw string, absent bool, err error) {
	if dir == "" {
		dir = "."
	}
	if err := ctx.Err(); err != nil {
		return "", "", false, err
	}
	absDir, absErr := filepath.Abs(dir)
	if absErr != nil {
		absDir = dir
	}
	if _, lookErr := exec.LookPath("git"); lookErr != nil {
		if !hasAncestorGitEntry(absDir) {
			return "", "", true, nil
		}
		return "", "", false, &UserError{
			Msg:  "git is not installed on this laptop",
			Hint: "Install git, then run the command again.",
			Code: "no_git",
		}
	}
	out, gerr := seedGitOut(ctx, dir, []string{"LC_ALL=C"}, "remote", "get-url", "origin")
	if gerr != nil {
		if ctx.Err() != nil {
			return "", "", false, ctx.Err()
		}
		if isConfirmedNotGitRepo(absDir, gerr) || isNoSuchGitRemote(gerr) {
			return "", "", true, nil
		}
		return "", "", false, &UserError{
			Msg:  fmt.Sprintf("could not inspect git origin in %s: %v", CleanPath(dir), CleanLine(gerr.Error())),
			Hint: "Check the repository with git status, or pass --repo <host>/<owner>/<repo> explicitly.",
			Code: "repo_inspect_failed",
		}
	}
	raw = strings.TrimSpace(out)
	norm := NormalizeRepoOrigin(raw)
	if norm == "" {
		return "", raw, true, nil
	}
	return norm, raw, false, nil
}

func isNoSuchGitRemote(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "no such remote")
}

// NormalizeRepoOrigin strips scheme, userinfo, scp colon and .git suffix from a
// git remote URL so it matches [repos."<name>"] keys in config.toml.
func NormalizeRepoOrigin(raw string) string {
	return api.NormalizeRepoOrigin(raw)
}
