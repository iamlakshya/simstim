//go:build unix

package classify

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"

	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

func configureCommandProcessGroup(cmd *exec.Cmd, guard *procrun.ProcessGuard, started <-chan struct{}) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		<-started
		var kerr error
		_, _ = guard.WithLivePID(nil, func(pid int) error {
			if pid <= 1 || pid == syscall.Getpgrp() {
				return nil
			}
			err := syscall.Kill(-pid, syscall.SIGKILL)
			if errors.Is(err, syscall.ESRCH) {
				return nil
			}
			if err != nil {
				kerr = fmt.Errorf("classify: stop judge command group %d: %w", pid, err)
			}
			return kerr
		})
		return kerr
	}
}
