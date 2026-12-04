//go:build !unix

package hosttest

import (
	"os/exec"
	"time"
)

func configureRunCmd(cmd *exec.Cmd) {
	cmd.WaitDelay = 500 * time.Millisecond
}
