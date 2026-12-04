//go:build unix

package stdiopoll

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Promote returns a pollable *os.File for f so Go's netpoller can interrupt
// blocked reads and writes with deadlines and Close.
//
// When f is a pipe or socket that either is process stdio (os.Stdin,
// os.Stdout, os.Stderr) or arrived in blocking mode (returning
// os.ErrNoDeadline), Promote duplicates its descriptor with F_DUPFD_CLOEXEC,
// sets O_NONBLOCK and wraps it with os.NewFile so Go registers the duplicate
// with epoll or kqueue. In that case owned is true and the caller is
// responsible for closing the returned *os.File without ever closing f itself.
//
// For nil, regular files, terminals, or non-process-stdio descriptors that
// already support deadlines, Promote returns (f, false, nil).
func Promote(f *os.File, forRead bool) (pf *os.File, owned bool, err error) {
	if f == nil {
		return nil, false, nil
	}
	probeErr := probeDeadline(f, forRead)
	if probeErr != nil && !errors.Is(probeErr, os.ErrNoDeadline) {
		return nil, false, fmt.Errorf("probe stdio deadline: %w", probeErr)
	}
	if probeErr == nil && !IsProcessStdio(f) {
		return f, false, nil
	}
	info, err := f.Stat()
	if err != nil {
		return nil, false, fmt.Errorf("stat stdio stream: %w", err)
	}
	if info.Mode()&(os.ModeNamedPipe|os.ModeSocket) == 0 {
		return f, false, nil
	}
	sc, err := f.SyscallConn()
	if err != nil {
		return nil, false, fmt.Errorf("access stdio descriptor: %w", err)
	}
	var dupFD int
	var dupErr error
	if cerr := sc.Control(func(fd uintptr) {
		dupFD, dupErr = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	}); cerr != nil {
		return nil, false, fmt.Errorf("duplicate stdio descriptor: %w", cerr)
	}
	if dupErr != nil {
		return nil, false, fmt.Errorf("duplicate stdio descriptor: %w", dupErr)
	}
	if err := unix.SetNonblock(dupFD, true); err != nil {
		_ = unix.Close(dupFD)
		return nil, false, fmt.Errorf("set non-blocking stdio descriptor: %w", err)
	}
	pf = os.NewFile(uintptr(dupFD), f.Name())
	if err := probeDeadline(pf, forRead); err != nil {
		_ = pf.Close()
		return nil, false, fmt.Errorf("verify non-blocking stdio deadline: %w", err)
	}
	return pf, true, nil
}

func probeDeadline(f *os.File, forRead bool) error {
	if forRead {
		if err := f.SetReadDeadline(time.Time{}); err != nil {
			return fmt.Errorf("set read deadline: %w", err)
		}
		return nil
	}
	if err := f.SetWriteDeadline(time.Time{}); err != nil {
		return fmt.Errorf("set write deadline: %w", err)
	}
	return nil
}
