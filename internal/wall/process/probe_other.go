//go:build !linux

package process

func landlockABI() int { return 0 }
func seccompOK() bool  { return false }
