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

const (
	// defaultHolderPTYMaxBufferedBytes bounds queued unwritten PTY input bytes
	// before callers apply back-pressure.
	defaultHolderPTYMaxBufferedBytes = 1 << 20
	holderPTYWriteChunkBytes         = 32 << 10
)

// PTY write and shutdown-join bounds for Holder. Tests may shorten them.
var (
	holderPTYWriteTimeout     = 2 * time.Second
	holderStopJoinTimeout     = 3 * time.Second
	holderPTYMaxBufferedBytes = defaultHolderPTYMaxBufferedBytes
)

type ptyWriteQueue struct {
	buf         []byte
	started     bool
	enqueuing   bool
	enqueueFree chan struct{}
	wake        chan struct{}
	space       chan struct{}
	done        chan struct{}
}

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

// writePTY enqueues p for ordered, byte-exact delivery to the holder's PTY
// master, bounding how long RPC callers wait if the PTY write queue is full.
func (h *Holder) writePTY(p []byte) error {
	return h.writePTYBounded(p, holderPTYWriteTimeout, nil)
}

// writePTYCancel enqueues p for ordered, byte-exact delivery to the holder's
// PTY master, applying back-pressure when the queue is full until either the
// agent drains, cancel closes, or closePTY shuts down the holder.
func (h *Holder) writePTYCancel(p []byte, cancel <-chan struct{}) error {
	if err := h.writePTYBounded(p, 0, cancel); err != nil && !errors.Is(err, os.ErrClosed) {
		return err
	}
	return nil
}

func (h *Holder) acquirePTYEnqueue(timeoutC <-chan time.Time, cancel <-chan struct{}) error {
	for {
		h.life.ptyMu.Lock()
		if h.life.ptyClosed || h.ptmx == nil {
			h.life.ptyMu.Unlock()
			return os.ErrClosed
		}
		q := &h.life.ptyQ
		if !q.enqueuing {
			q.enqueuing = true
			h.life.ptyMu.Unlock()
			return nil
		}
		if q.enqueueFree == nil {
			q.enqueueFree = make(chan struct{})
		}
		freeCh := q.enqueueFree
		h.life.ptyMu.Unlock()

		select {
		case <-freeCh:
		case <-cancel:
			return os.ErrClosed
		case <-timeoutC:
			return fmt.Errorf("write pty: %w", os.ErrDeadlineExceeded)
		}
	}
}

func (h *Holder) releasePTYEnqueue() {
	h.life.ptyMu.Lock()
	q := &h.life.ptyQ
	q.enqueuing = false
	if q.enqueueFree != nil {
		close(q.enqueueFree)
		q.enqueueFree = nil
	}
	h.life.ptyMu.Unlock()
}

func (h *Holder) writePTYBounded(p []byte, timeout time.Duration, cancel <-chan struct{}) error {
	if len(p) == 0 {
		return nil
	}

	maxBuf := holderPTYMaxBufferedBytes
	if maxBuf <= 0 {
		maxBuf = defaultHolderPTYMaxBufferedBytes
	}

	var (
		timer    *time.Timer
		timeoutC <-chan time.Time
	)
	if timeout > 0 {
		timer = time.NewTimer(timeout)
		defer timer.Stop()
		timeoutC = timer.C
	}

	if err := h.acquirePTYEnqueue(timeoutC, cancel); err != nil {
		return err
	}
	defer h.releasePTYEnqueue()

	rem := p
	for len(rem) > 0 {
		h.life.ptyMu.Lock()
		if h.life.ptyClosed || h.ptmx == nil {
			h.life.ptyMu.Unlock()
			return os.ErrClosed
		}
		h.ensurePTYWriterLocked()
		q := &h.life.ptyQ
		avail := maxBuf - len(q.buf)
		need := 1
		if timeout > 0 && len(rem) <= maxBuf {
			need = len(rem)
		}
		if avail >= need {
			take := min(len(rem), avail)
			q.buf = append(q.buf, rem[:take]...)
			rem = rem[take:]
			signalPTYWakeLocked(q)
			h.life.ptyMu.Unlock()
			continue
		}
		if q.space == nil {
			q.space = make(chan struct{})
		}
		spaceCh := q.space
		h.life.ptyMu.Unlock()

		select {
		case <-spaceCh:
		case <-cancel:
			return os.ErrClosed
		case <-timeoutC:
			return fmt.Errorf("write pty: %w", os.ErrDeadlineExceeded)
		}
	}
	return nil
}

func (h *Holder) ensurePTYWriterLocked() {
	q := &h.life.ptyQ
	if q.started {
		return
	}
	q.started = true
	q.wake = make(chan struct{}, 1)
	q.done = make(chan struct{})
	ptmx := h.ptmx
	go h.ptyWriteLoop(ptmx, q.wake, q.done)
}

func signalPTYWakeLocked(q *ptyWriteQueue) {
	if q.wake == nil {
		return
	}
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (h *Holder) ptyWriteLoop(ptmx *os.File, wake <-chan struct{}, done chan struct{}) {
	defer close(done)
	scratch := make([]byte, 0, holderPTYWriteChunkBytes)
	for {
		h.life.ptyMu.Lock()
		if h.life.ptyClosed {
			h.life.ptyMu.Unlock()
			return
		}
		q := &h.life.ptyQ
		if len(q.buf) == 0 {
			h.life.ptyMu.Unlock()
			<-wake
			continue
		}
		nChunk := min(len(q.buf), holderPTYWriteChunkBytes)
		scratch = append(scratch[:0], q.buf[:nChunk]...)
		h.life.ptyMu.Unlock()

		n, err := ptmx.Write(scratch)

		h.life.ptyMu.Lock()
		if n > 0 {
			if n > len(q.buf) {
				n = len(q.buf)
			}
			copy(q.buf, q.buf[n:])
			q.buf = q.buf[:len(q.buf)-n]
			if q.space != nil {
				close(q.space)
				q.space = nil
			}
		}
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) && !h.life.ptyClosed {
				_ = ptmx.SetWriteDeadline(time.Time{})
				h.life.ptyMu.Unlock()
				continue
			}
			if !h.life.ptyClosed && h.log != nil && !errors.Is(err, os.ErrClosed) && !errors.Is(err, syscall.EIO) {
				h.log.Warn("pty write failed", "err", err)
			}
			h.life.ptyClosed = true
			if q.space != nil {
				close(q.space)
				q.space = nil
			}
			if q.enqueueFree != nil {
				close(q.enqueueFree)
				q.enqueueFree = nil
			}
			h.life.ptyMu.Unlock()
			return
		}
		h.life.ptyMu.Unlock()
	}
}

// closePTY cancels pending PTY deadlines and closes the PTY master once so
// readLoop, ptyWriteLoop, ptyOut and socket input writers unblock before
// shutdown joins them.
func (h *Holder) closePTY() {
	h.life.ptyMu.Lock()
	if h.life.ptyClosed {
		h.life.ptyMu.Unlock()
		return
	}
	h.life.ptyClosed = true
	if h.life.ptyQ.space != nil {
		close(h.life.ptyQ.space)
		h.life.ptyQ.space = nil
	}
	if h.life.ptyQ.enqueueFree != nil {
		close(h.life.ptyQ.enqueueFree)
		h.life.ptyQ.enqueueFree = nil
	}
	signalPTYWakeLocked(&h.life.ptyQ)
	ptmx := h.ptmx
	h.life.ptyMu.Unlock()
	if ptmx != nil {
		_ = ptmx.SetDeadline(time.Now())
		_ = ptmx.Close()
	}
}

func (h *Holder) ptyWriterDone() <-chan struct{} {
	h.life.ptyMu.Lock()
	done := h.life.ptyQ.done
	h.life.ptyMu.Unlock()
	return done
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
		if h.readDone != nil {
			close(h.readDone)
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
