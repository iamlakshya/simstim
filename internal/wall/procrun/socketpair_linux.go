//go:build linux

package procrun

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// SocketpairCLOEXEC creates a connected Unix stream socket pair with
// SOCK_CLOEXEC set atomically in the kernel so concurrent forks in other
// goroutines can never inherit either descriptor.
func SocketpairCLOEXEC() (hostFile, guestFile *os.File, err error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("create link socket pair: %w. Try: check open file limits on the host", err)
	}
	return os.NewFile(uintptr(fds[0]), "link-supervisor"), os.NewFile(uintptr(fds[1]), "link-guest"), nil
}
