package host

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// PTY write and shutdown-join bounds for Holder. Tests may shorten them.
var (
	holderPTYWriteTimeout = 2 * time.Second
	holderStopJoinTimeout = 3 * time.Second
)

// promotePTYMaster replaces a blocking PTY master *os.File with a non-blocking
// F_DUPFD_CLOEXEC duplicate registered with Go's netpoller so SetDeadline and
// Close immediately interrupt blocked Read/Write syscalls during shutdown.
func promotePTYMaster(f *os.File) *os.File {
	if f == nil {
		return nil
	}
	if err := f.SetWriteDeadline(time.Time{}); err == nil {
		return f
	}
	sc, err := f.SyscallConn()
	if err != nil {
		return f
	}
	var (
		dupFD  int
		dupErr error
	)
	if cerr := sc.Control(func(fd uintptr) {
		dupFD, dupErr = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	}); cerr != nil || dupErr != nil || dupFD < 0 {
		return f
	}
	if err := unix.SetNonblock(dupFD, true); err != nil {
		_ = unix.Close(dupFD)
		return f
	}
	pf := os.NewFile(uintptr(dupFD), f.Name())
	if err := pf.SetWriteDeadline(time.Time{}); err != nil {
		_ = pf.Close()
		return f
	}
	_ = f.Close()
	return pf
}

// writePTY writes p to the holder's PTY master under a bounded write deadline
// coordinated with closePTY so shutdown interrupts stalled writes cleanly.
func (h *Holder) writePTY(p []byte) error {
	h.life.ptyMu.Lock()
	if h.life.ptyClosed || h.ptmx == nil {
		h.life.ptyMu.Unlock()
		return os.ErrClosed
	}
	ptmx := h.ptmx
	if holderPTYWriteTimeout > 0 {
		_ = ptmx.SetWriteDeadline(time.Now().Add(holderPTYWriteTimeout))
	}
	h.life.ptyMu.Unlock()
	if _, err := ptmx.Write(p); err != nil {
		return fmt.Errorf("write pty: %w", err)
	}
	return nil
}

// closePTY cancels pending PTY deadlines and closes the PTY master once so
// readLoop, ptyOut and socket input writers unblock before shutdown joins them.
func (h *Holder) closePTY() {
	h.life.ptyMu.Lock()
	if h.life.ptyClosed {
		h.life.ptyMu.Unlock()
		return
	}
	h.life.ptyClosed = true
	ptmx := h.ptmx
	h.life.ptyMu.Unlock()
	if ptmx != nil {
		_ = ptmx.SetDeadline(time.Now())
		_ = ptmx.Close()
	}
}

func (h *Holder) ptyForegroundPgrp() (int, bool) {
	h.life.ptyMu.Lock()
	if h.life.ptyClosed || h.ptmx == nil {
		h.life.ptyMu.Unlock()
		return 0, false
	}
	ptmx := h.ptmx
	h.life.ptyMu.Unlock()
	sc, err := ptmx.SyscallConn()
	if err != nil {
		return 0, false
	}
	var (
		pgrp int
		ierr error
	)
	if cerr := sc.Control(func(fd uintptr) {
		pgrp, ierr = unix.IoctlGetInt(int(fd), unix.TIOCGPGRP)
	}); cerr != nil || ierr != nil || pgrp <= 0 {
		return 0, false
	}
	return pgrp, true
}

func waitChanBounded(ch <-chan struct{}, timeout time.Duration) bool {
	if ch == nil {
		return true
	}
	if timeout <= 0 {
		<-ch
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-timer.C:
		return false
	}
}

func waitGroupBounded(wg *sync.WaitGroup, timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	return waitChanBounded(done, timeout)
}

func (h *Holder) readLoop() {
	defer func() {
		close(h.readDone)
		if h.life.readDone != nil {
			close(h.life.readDone)
		}
	}()
	buf := make([]byte, 64<<10)
	for {
		n, err := h.ptmx.Read(buf)
		if n > 0 {
			h.output(buf[:n])
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, syscall.EIO) && !errors.Is(err, os.ErrClosed) && !errors.Is(err, os.ErrDeadlineExceeded) {
				h.log.Warn("pty read failed", "err", err)
			}
			return
		}
	}
}
