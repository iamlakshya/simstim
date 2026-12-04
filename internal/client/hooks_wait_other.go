//go:build unix && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package client

import "fmt"

func waitOwnedPIDUnreaped(pid int) error {
	return fmt.Errorf("unreaped exit watch for pid %d is unsupported on this platform", pid)
}
