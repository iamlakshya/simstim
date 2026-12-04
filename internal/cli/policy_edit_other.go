//go:build !unix

package cli

import "os/exec"

func configureEditorProcessGroup(*exec.Cmd) {}
