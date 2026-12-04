package microvm

import (
	"fmt"

	"github.com/iamlakshya/simstim/internal/api"
)

const mib int64 = 1 << 20

// GuestMemoryMiB validates guestBytes and returns the whole MiB passed to the
// VMM's guest memory configuration.
func GuestMemoryMiB(guestBytes int64) (int64, error) {
	if guestBytes < api.MinMemoryMax {
		return 0, HintError(fmt.Sprintf("guest memory %d MiB is below the 256 MiB minimum", guestBytes/mib), "Set --memory-max to 256M or higher.")
	}
	return (guestBytes + mib - 1) / mib, nil
}
