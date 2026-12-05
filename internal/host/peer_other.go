//go:build !linux

package host

import (
	"errors"
	"net"
	"syscall"
)

// peerOf has no peer to read here. Hosts run Linux. Elsewhere, as on a
// developer's Mac, sessions have no systemd unit, so the holder keeps the
// role check alone and never asks for the peer.
func peerOf(net.Conn) (peer, error) {
	return peer{}, errors.New("this system gives no peer's cgroup")
}

func closeFD(fd int) { _ = syscall.Close(fd) }

func pinFromInheritedPidfd(fd, _ int) (*initPin, error) {
	_ = syscall.Close(fd)
	return nil, errors.New("pidfds are not supported on this platform. Try: run sessions on a Linux host")
}

func openInitPidfd(int) (*initPin, error) {
	return nil, errors.New("pidfds are not supported on this platform. Try: run sessions on a Linux host")
}
