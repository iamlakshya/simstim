// Package guest embeds guest/supply.lock so supply checks and host doctor
// read runtime pin versions and dates from a single source of truth.
package guest

import _ "embed"

// SupplyLock holds the raw bytes of guest/supply.lock.
//
//go:embed supply.lock
var SupplyLock []byte
