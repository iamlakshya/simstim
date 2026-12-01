//go:build unix

package sshserve

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// prepareStdioFile ensures pipe and socket *os.File streams are registered with
// Go's netpoller so deadlines and Close wake blocked syscalls. Inherited
// ProxyCommand descriptors (such as os.Stdin and os.Stdout) arrive in blocking
// mode, where Go's os.NewFile does not register them with the poller;
// duplicating with F_DUPFD_CLOEXEC and setting O_NONBLOCK before os.NewFile
// registers the duplicate with epoll or kqueue.
func prepareStdioFile(f *os.File, forRead bool) (*os.File, func() error, error) {
	var probeErr error
	if forRead {
		probeErr = f.SetReadDeadline(time.Time{})
	} else {
		probeErr = f.SetWriteDeadline(time.Time{})
	}
	if probeErr == nil {
		return f, nil, nil
	}
	if !errors.Is(probeErr, os.ErrNoDeadline) {
		return nil, nil, fmt.Errorf("probe stdio deadline: %w", probeErr)
	}
	info, err := f.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("stat stdio stream: %w", err)
	}
	if info.Mode()&(os.ModeNamedPipe|os.ModeSocket) == 0 {
		return f, nil, nil
	}
	sc, err := f.SyscallConn()
	if err != nil {
		return nil, nil, fmt.Errorf("access stdio descriptor: %w", err)
	}
	var dupFD int
	var dupErr error
	if cerr := sc.Control(func(fd uintptr) {
		dupFD, dupErr = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	}); cerr != nil {
		return nil, nil, fmt.Errorf("duplicate stdio descriptor: %w", cerr)
	}
	if dupErr != nil {
		return nil, nil, fmt.Errorf("duplicate stdio descriptor: %w", dupErr)
	}
	if err := unix.SetNonblock(dupFD, true); err != nil {
		_ = unix.Close(dupFD)
		return nil, nil, fmt.Errorf("set non-blocking stdio descriptor: %w", err)
	}
	pf := os.NewFile(uintptr(dupFD), f.Name())
	if forRead {
		probeErr = pf.SetReadDeadline(time.Time{})
	} else {
		probeErr = pf.SetWriteDeadline(time.Time{})
	}
	if probeErr != nil {
		_ = pf.Close()
		return nil, nil, fmt.Errorf("verify non-blocking stdio deadline: %w", probeErr)
	}
	return pf, f.Close, nil
}
