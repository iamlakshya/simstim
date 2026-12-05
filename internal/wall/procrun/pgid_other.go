//go:build !unix

package procrun

import "os/exec"

func killOwnedProcessGroup(*exec.Cmd, int) {}
