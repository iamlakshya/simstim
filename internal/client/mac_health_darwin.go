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
	battOut, _ := exec.CommandContext(pctx, "pmset", "-g", "batt").Output()
	customOut, _ := exec.CommandContext(pctx, "pmset", "-g").Output()
	return parseMacPowerStatus(string(battOut), string(customOut))
}
