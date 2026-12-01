//go:build darwin

package client

import (
	"context"
	"os/exec"
	"time"
)

// LocalMacHostPowerHealth checks macOS battery and sleep settings for a local
// Mac Lima host (isolation spec 14.11.1, 18.4).
func LocalMacHostPowerHealth(ctx context.Context, h Host) (onBattery, sleepOn bool) {
	if h.Machine == nil || h.Machine.Provider != "lima" {
		return false, false
	}
	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	battCmd := exec.CommandContext(pctx, "pmset", "-g", "batt")
	battCmd.WaitDelay = time.Second
	battOut, battErr := runBoundedOutput(battCmd, maxLocalCmdOutputBytes)
	if battErr != nil {
		DebugLog().Debug("pmset battery check failed", "host", h.Name, "err", battErr)
	}
	customCmd := exec.CommandContext(pctx, "pmset", "-g")
	customCmd.WaitDelay = time.Second
	customOut, customErr := runBoundedOutput(customCmd, maxLocalCmdOutputBytes)
	if customErr != nil {
		DebugLog().Debug("pmset power check failed", "host", h.Name, "err", customErr)
	}
	return parseMacPowerStatus(string(battOut), string(customOut))
}
