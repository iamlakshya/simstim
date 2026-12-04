//go:build unix

package cli

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"
)

func configureEditorProcessGroup(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error {
		if c.Process == nil {
			return nil
		}
		if err := syscall.Kill(-c.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("kill editor process group: %w", err)
		}
		return nil
	}
}
