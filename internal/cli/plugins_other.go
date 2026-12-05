//go:build !unix

package cli

import "os/exec"

func pluginExitCode(err *exec.ExitError) int {
	if code := err.ExitCode(); code >= 0 {
		return code
	}
	return 1
}
