//go:build unix

package cli

import (
	"os/exec"
	"syscall"
)

func pluginExitCode(err *exec.ExitError) int {
	if ws, ok := err.Sys().(syscall.WaitStatus); ok {
		if ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ws.ExitStatus()
	}
	if code := err.ExitCode(); code >= 0 {
		return code
	}
	return 1
}
