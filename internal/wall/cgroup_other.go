//go:build !linux

package wall

import (
	"context"
	"errors"
)

// ChildCgroup is a stub on non-Linux hosts.
type ChildCgroup struct{}

// PrepareChildCgroup returns (nil, nil) on non-Linux hosts.
func PrepareChildCgroup(string) (*ChildCgroup, error) { return nil, nil }

// Dir returns "" on non-Linux hosts.
func (*ChildCgroup) Dir() string { return "" }

// FD returns -1 on non-Linux hosts.
func (*ChildCgroup) FD() int { return -1 }

// CloseFD is a no-op on non-Linux hosts.
func (*ChildCgroup) CloseFD() {}

// AddPID returns an error on non-Linux hosts.
func (*ChildCgroup) AddPID(int) error { return errors.New("cgroups require Linux") }

// Freeze returns an error on non-Linux hosts.
func (*ChildCgroup) Freeze(context.Context) error { return errors.New("cgroups require Linux") }

// Thaw is a no-op on non-Linux hosts.
func (*ChildCgroup) Thaw() error { return nil }

// Remove is a no-op on non-Linux hosts.
func (*ChildCgroup) Remove() error { return nil }

// FreezeProcessTree is unsupported on non-Linux hosts.
func FreezeProcessTree(context.Context, int) ([]int, error) {
	return nil, errors.New("process-tree freeze requires Linux")
}

// ThawProcessTree is a no-op on non-Linux hosts.
func ThawProcessTree(int, []int) error { return nil }

// ProbeReflink returns false on non-Linux hosts.
func ProbeReflink(string) bool { return false }
