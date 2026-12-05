//go:build unix

package supervisor

import (
	"net"
	"os"
	"syscall"
)

func unixSocketPair() (net.Conn, net.Conn, bool) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, nil, false
	}
	f0 := os.NewFile(uintptr(fds[0]), "sp0")
	f1 := os.NewFile(uintptr(fds[1]), "sp1")
	c0, err0 := net.FileConn(f0)
	c1, err1 := net.FileConn(f1)
	_ = f0.Close()
	_ = f1.Close()
	if err0 != nil || err1 != nil {
		if c0 != nil {
			_ = c0.Close()
		}
		if c1 != nil {
			_ = c1.Close()
		}
		return nil, nil, false
	}
	return c0, c1, true
}
