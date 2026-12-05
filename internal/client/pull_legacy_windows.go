//go:build windows

package client

import (
	"context"

	"github.com/iamlakshya/simstim/internal/brand"
)

type legacySSHCapProxy struct {
	sshCmd string
}

func startLegacySSHCapProxy(_ context.CancelFunc, hostName, _ string, _ int64) (*legacySSHCapProxy, error) {
	return nil, &UserError{
		Msg:  "cannot enforce the pull size limit over legacy SSH on Windows",
		Hint: brand.Name + " host upgrade " + ShellWord(hostName),
		Code: "helper_old",
	}
}

func (p *legacySSHCapProxy) Exceeded() bool { return false }
func (p *legacySSHCapProxy) Close()         {}
