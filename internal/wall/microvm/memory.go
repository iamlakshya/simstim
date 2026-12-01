package microvm

import (
	"fmt"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

const mib int64 = 1 << 20

// Reserve returns the host-side memory reserve outside guest RAM for a microvm
// with guestBytes of RAM (isolation spec 20.10, decision 0040):
//
//	reserve = 128 MiB + guestBytes / 256, rounded up to a whole MiB.
func Reserve(guestBytes int64) int64 {
	return sandbox.MicroVMReserve(guestBytes)
}

// UnitMemoryMax returns the systemd unit MemoryMax for a microvm with
// guestBytes of guest RAM (isolation spec 20.10, decision 0040).
func UnitMemoryMax(guestBytes int64) int64 {
	return sandbox.MicroVMUnitMemoryMax(guestBytes)
}

// GuestMemoryMiB validates guestBytes and returns the whole MiB passed to the
// VMM's guest memory configuration.
func GuestMemoryMiB(guestBytes int64) (int64, error) {
	if guestBytes < api.MinMemoryMax {
		return 0, fmt.Errorf("guest memory %d MiB is below the 256 MiB minimum. Try: set --memory-max to 256M or higher", guestBytes/mib)
	}
	return (guestBytes + mib - 1) / mib, nil
}
