//go:build !unix

package classify

import (
	"os/exec"

	"github.com/iamlakshya/simstim/internal/wall/procrun"
)

func configureCommandProcessGroup(_ *exec.Cmd, _ *procrun.ProcessGuard, _ <-chan struct{}) {}
