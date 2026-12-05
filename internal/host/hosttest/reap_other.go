//go:build !linux

package hosttest

import "time"

func reapEnvChildren(string, time.Duration) {}
