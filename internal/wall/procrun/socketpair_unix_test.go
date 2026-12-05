//go:build unix

package procrun

import (
	"syscall"
	"testing"
)

func TestSocketpairCLOEXECSetsFlag(t *testing.T) {
	a, b, err := SocketpairCLOEXEC()
	if err != nil {
		t.Fatalf("SocketpairCLOEXEC: %v", err)
	}
	defer a.Close()
	defer b.Close()

	for name, fd := range map[string]uintptr{"host": a.Fd(), "guest": b.Fd()} {
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
		if errno != 0 {
			t.Fatalf("fcntl(%s, F_GETFD): %v", name, errno)
		}
		if flags&syscall.FD_CLOEXEC == 0 {
			t.Errorf("%s socket missing FD_CLOEXEC (flags=0x%x)", name, flags)
		}
	}
}
