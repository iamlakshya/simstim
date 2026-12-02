//go:build unix

package host

import (
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// prepareBridgeStdio promotes inherited blocking Unix pipe or socket *os.File
// streams to non-blocking pollable duplicates registered with Go's netpoller so
// read/write deadlines and Close interrupt blocked syscalls cleanly.
func prepareBridgeStdio(in io.Reader, out io.Writer) (io.Reader, io.Writer, func()) {
	var closers []func()
	if w, ok := in.(*watched); ok {
		if f, ok := w.in.(*os.File); ok {
			if pf, clean := promoteStdioFile(f, true); clean != nil {
				w.in = pf
				closers = append(closers, clean)
			}
		}
	} else if f, ok := in.(*os.File); ok {
		if pf, clean := promoteStdioFile(f, true); clean != nil {
			in = pf
			closers = append(closers, clean)
		}
	}
	if f, ok := out.(*os.File); ok {
		if pf, clean := promoteStdioFile(f, false); clean != nil {
			out = pf
			closers = append(closers, clean)
		}
	}
	return in, out, func() {
		for _, fn := range closers {
			fn()
		}
	}
}

func promoteStdioFile(f *os.File, forRead bool) (*os.File, func()) {
	if f == nil {
		return f, nil
	}
	var probeErr error
	if forRead {
		probeErr = f.SetReadDeadline(time.Time{})
	} else {
		probeErr = f.SetWriteDeadline(time.Time{})
	}
	if probeErr == nil || !errors.Is(probeErr, os.ErrNoDeadline) {
		return f, nil
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&(os.ModeNamedPipe|os.ModeSocket) == 0 {
		return f, nil
	}
	sc, err := f.SyscallConn()
	if err != nil {
		return f, nil
	}
	var (
		dupFD  int
		dupErr error
	)
	if cerr := sc.Control(func(fd uintptr) {
		dupFD, dupErr = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	}); cerr != nil || dupErr != nil || dupFD < 0 {
		return f, nil
	}
	if err := unix.SetNonblock(dupFD, true); err != nil {
		_ = unix.Close(dupFD)
		return f, nil
	}
	pf := os.NewFile(uintptr(dupFD), f.Name())
	if forRead {
		probeErr = pf.SetReadDeadline(time.Time{})
	} else {
		probeErr = pf.SetWriteDeadline(time.Time{})
	}
	if probeErr != nil {
		_ = pf.Close()
		return f, nil
	}
	return pf, func() { _ = pf.Close() }
}
