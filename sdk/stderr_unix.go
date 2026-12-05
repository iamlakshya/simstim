//go:build unix

package sdk

import (
	"io"
	"math"
	"os"
	"syscall"
	"time"
)

// dupPollableStderrFile duplicates a caller-owned pollable *os.File pipe or
// socket onto an SDK-owned descriptor so shutdown can interrupt and join a
// blocked mirror write via deadlines and Close without modifying caller
// deadlines or closing the caller's file.
func dupPollableStderrFile(dst io.Writer) *os.File {
	f, ok := dst.(*os.File)
	if !ok || f == nil {
		return nil
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&(os.ModeNamedPipe|os.ModeSocket) == 0 {
		return nil
	}
	sc, err := f.SyscallConn()
	if err != nil {
		return nil
	}
	var dupFD int
	var dupErr error
	if cerr := sc.Control(func(fd uintptr) {
		if fd > math.MaxInt {
			dupErr = syscall.EBADF
			return
		}
		syscall.ForkLock.RLock()
		dupFD, dupErr = syscall.Dup(int(fd))
		if dupErr == nil {
			syscall.CloseOnExec(dupFD)
		}
		syscall.ForkLock.RUnlock()
	}); cerr != nil || dupErr != nil || dupFD < 0 {
		return nil
	}
	dupFile := os.NewFile(uintptr(dupFD), f.Name())
	if dupFile == nil {
		_ = syscall.Close(dupFD)
		return nil
	}
	if err := dupFile.SetWriteDeadline(time.Time{}); err != nil {
		_ = dupFile.Close()
		return nil
	}
	return dupFile
}
