//go:build !darwin

package client

import "context"

// LocalMacHostPowerHealth reports macOS battery and sleep health items on
// darwin hosts; on other platforms it is a no-op.
func LocalMacHostPowerHealth(context.Context, Host) (onBattery, sleepOn bool) {
	return false, false
}
