package client

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// DeleteLines say what deleting the session s on host does, for the
// question before it: what stops, and what stays. The launcher's delete
// sheet and the rm command ask with the same lines. folder is the
// session's folder as the user reads it, such as ~/src/app. The host's
// words are cleaned of control and hidden characters.
//
// A folder stays, except a worktree that the session made: the host
// removes it with its branch when it has no changes and no new commits.
// The helper does not say which session made a worktree, so a folder in
// the helper's worktrees gets a line that is true either way.
func DeleteLines(s Session, host, folder string) []string {
	oneLine := strings.NewReplacer("\r\n", " ", "\n", " ", "\t", " ")
	agent := api.CleanText(oneLine.Replace(s.Agent), 200)
	host = api.CleanText(oneLine.Replace(host), 200)
	folder = api.CleanText(oneLine.Replace(folder), 1000)
	if api.IsWalled(s.Wall) {
		level := api.CleanText(oneLine.Replace(s.Wall.Level), 40)
		if level == "" {
			level = "walled"
		}
		if s.SandboxOf != "" {
			if Ended(s) {
				return []string{
					fmt.Sprintf("This removes the session from %s.", host),
					"The sandbox and its other sessions stay.",
				}
			}
			return []string{
				fmt.Sprintf("This stops %s on %s and removes this session from the sandbox.", agent, host),
				"The sandbox and its other sessions stay. Unsaved work in the agent is lost.",
			}
		}
		if Ended(s) {
			return []string{
				fmt.Sprintf("This deletes the %s sandbox on %s, its workspace disk, its state and its audit log.", level, host),
				"Any unpulled commits or files left inside the sandbox are lost. Pull what you want to keep first.",
			}
		}
		return []string{
			fmt.Sprintf("This stops %s on %s and deletes its %s sandbox, its workspace disk, its state and its audit log.", agent, host, level),
			"Any unpulled commits or files left inside the sandbox are lost. Pull what you want to keep first.",
		}
	}
	stays := fmt.Sprintf("The folder %s stays.", folder)
	if MaybeWorktree(s) {
		stays = fmt.Sprintf("If the session made the worktree %s, it goes with its branch, unless it has changes or new commits.", folder)
	}
	if Ended(s) {
		// Nothing runs that could lose work: say only what goes.
		return []string{fmt.Sprintf("This removes the session from %s.", host), stays}
	}
	return []string{
		fmt.Sprintf("This stops %s on %s and removes the session.", agent, host),
		stays + " Unsaved work in the agent is lost.",
	}
}

// MaybeWorktree reports whether the session s runs in the helper's folder
// of worktrees on the host. The session may have made that worktree, or
// may only have started in it.
func MaybeWorktree(s Session) bool {
	return strings.Contains(s.Cwd, "/"+brand.Name+"/worktrees/")
}
