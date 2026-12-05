//go:build unix && !linux

package procrun

import (
	"fmt"
	"os"
	"syscall"
)

// SocketpairCLOEXEC creates a connected Unix stream socket pair under
// syscall.ForkLock so concurrent exec.Cmd.Start calls cannot inherit either
// descriptor before FD_CLOEXEC is set.
func SocketpairCLOEXEC() (hostFile, guestFile *os.File, err error) {
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		syscall.ForkLock.RUnlock()
		return nil, nil, fmt.Errorf("create link socket pair: %w. Try: check open file limits on the host", err)
	}
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])
	syscall.ForkLock.RUnlock()
	return os.NewFile(uintptr(fds[0]), "link-supervisor"), os.NewFile(uintptr(fds[1]), "link-guest"), nil
}
