//go:build unix

package mcp

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// prepareStdioFile promotes an *os.File pipe or socket into an owned
// non-blocking pollable duplicate descriptor when it is process stdio (fd 0/1/2)
// or arrived in blocking mode without netpoller deadline support.
//
// When ownsDup is true, closing the returned *os.File wakes any blocked Read or
// Write via Go's netpoller without closing process stdin, stdout or stderr.
func prepareStdioFile(f *os.File, forRead bool) (*os.File, bool) {
	if f == nil {
		return nil, false
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&(os.ModeNamedPipe|os.ModeSocket) == 0 {
		return f, false
	}
	if !isProcessStdio(f) && probeFileDeadline(f, forRead) {
		return f, false
	}
	sc, err := f.SyscallConn()
	if err != nil {
		return f, false
	}
	var dupFD int
	var dupErr error
	if cerr := sc.Control(func(fd uintptr) {
		dupFD, dupErr = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	}); cerr != nil || dupErr != nil {
		return f, false
	}
	if err := unix.SetNonblock(dupFD, true); err != nil {
		_ = unix.Close(dupFD)
		return f, false
	}
	pf := os.NewFile(uintptr(dupFD), f.Name())
	if !probeFileDeadline(pf, forRead) {
		_ = pf.Close()
		return f, false
	}
	return pf, true
}

func probeFileDeadline(f *os.File, forRead bool) bool {
	if forRead {
		return f.SetReadDeadline(time.Time{}) == nil
	}
	return f.SetWriteDeadline(time.Time{}) == nil
}
