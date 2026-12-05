//go:build linux

package guest

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// vsockListener wraps a Linux AF_VSOCK listening socket using Go's runtime
// netpoller via os.NewFile + SyscallConn.
type vsockListener struct {
	file *os.File
	port uint32
}

func listenVsock(port uint32) (*vsockListener, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("create AF_VSOCK socket: %w", err)
	}
	sa := &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: port}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bind AF_VSOCK port %d: %w", port, err)
	}
	if err := unix.Listen(fd, 8); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("listen AF_VSOCK port %d: %w", port, err)
	}
	return &vsockListener{
		file: os.NewFile(uintptr(fd), "vsock-listen"),
		port: port,
	}, nil
}

func (l *vsockListener) Accept() (net.Conn, error) {
	rc, err := l.file.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("vsock syscall conn: %w", err)
	}
	var (
		nfd      int
		remote   unix.Sockaddr
		acceptOp error
	)
	err = rc.Read(func(fd uintptr) bool {
		nfd, remote, acceptOp = accept4NoEINTR(int(fd))
		return !errors.Is(acceptOp, unix.EAGAIN) && !errors.Is(acceptOp, unix.EWOULDBLOCK)
	})
	if err != nil {
		return nil, fmt.Errorf("wait on vsock listener: %w", err)
	}
	if acceptOp != nil {
		return nil, fmt.Errorf("accept vsock connection: %w", acceptOp)
	}
	var peerCID, peerPort uint32
	if svm, ok := remote.(*unix.SockaddrVM); ok {
		peerCID, peerPort = svm.CID, svm.Port
	}
	return &vsockConn{
		file:   os.NewFile(uintptr(nfd), "vsock-conn"),
		local:  vsockAddr{cid: unix.VMADDR_CID_ANY, port: l.port},
		remote: vsockAddr{cid: peerCID, port: peerPort},
	}, nil
}

func accept4NoEINTR(fd int) (int, unix.Sockaddr, error) {
	return accept4NoEINTRWith(fd, unix.Accept4)
}

func accept4NoEINTRWith(fd int, fn func(int, int) (int, unix.Sockaddr, error)) (int, unix.Sockaddr, error) {
	for {
		nfd, remote, err := fn(fd, unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC)
		if !errors.Is(err, unix.EINTR) {
			return nfd, remote, err
		}
	}
}

func (l *vsockListener) Close() error {
	if l.file == nil {
		return nil
	}
	if err := l.file.Close(); err != nil {
		return fmt.Errorf("close vsock listener: %w", err)
	}
	return nil
}

type vsockAddr struct {
	cid  uint32
	port uint32
}

func (a vsockAddr) Network() string { return "vsock" }
func (a vsockAddr) String() string {
	return "vsock:" + strconv.FormatUint(uint64(a.cid), 10) + ":" + strconv.FormatUint(uint64(a.port), 10)
}

type vsockConn struct {
	file   *os.File
	local  vsockAddr
	remote vsockAddr
}

func (c *vsockConn) Read(b []byte) (int, error) {
	n, err := c.file.Read(b)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return n, io.EOF
		}
		return n, fmt.Errorf("read vsock: %w", err)
	}
	return n, nil
}

func (c *vsockConn) Write(b []byte) (int, error) {
	n, err := c.file.Write(b)
	if err != nil {
		return n, fmt.Errorf("write vsock: %w", err)
	}
	return n, nil
}

func (c *vsockConn) Close() error {
	if err := c.file.Close(); err != nil {
		return fmt.Errorf("close vsock: %w", err)
	}
	return nil
}

func (c *vsockConn) LocalAddr() net.Addr  { return c.local }
func (c *vsockConn) RemoteAddr() net.Addr { return c.remote }

func (c *vsockConn) SetDeadline(t time.Time) error {
	if err := c.file.SetDeadline(t); err != nil {
		return fmt.Errorf("set vsock deadline: %w", err)
	}
	return nil
}

func (c *vsockConn) SetReadDeadline(t time.Time) error {
	if err := c.file.SetReadDeadline(t); err != nil {
		return fmt.Errorf("set vsock read deadline: %w", err)
	}
	return nil
}

func (c *vsockConn) SetWriteDeadline(t time.Time) error {
	if err := c.file.SetWriteDeadline(t); err != nil {
		return fmt.Errorf("set vsock write deadline: %w", err)
	}
	return nil
}
