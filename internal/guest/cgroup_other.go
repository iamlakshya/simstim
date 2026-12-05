//go:build !linux

package guest

import "os/exec"

func openAgentCgroupFD(string) (int, func()) { return -1, func() {} }
func setCmdCgroupFD(*exec.Cmd, int)          {}
func hasCmdCgroupFD(*exec.Cmd) bool          { return false }
