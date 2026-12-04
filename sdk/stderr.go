package sdk

import (
	"bytes"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const maxStderrMirrorQueue = 64

// stderrRelay drains the child process's stderr pipe into a bounded in-memory
// tail buffer and optionally forwards chunks to a caller-supplied writer over
// a bounded non-blocking queue. Decoupling drainage from mirroring ensures a
// slow or unread caller writer never blocks the child process or cmd.Wait, and
// avoids mutating deadlines on caller-owned writers.
type stderrRelay struct {
	pipeR    *os.File
	dst      io.Writer
	ownedDst *os.File
	closeDst func() error

	drainDone  chan struct{}
	mirrorCh   chan []byte
	mirrorDone chan struct{}

	closePipeOnce  sync.Once
	interruptOnce  sync.Once
	closeOwnedOnce sync.Once
	closeDstOnce   sync.Once
	stopped        atomic.Bool

	mu  sync.Mutex
	max int
	buf []byte
}

func startStderrRelay(pipeR *os.File, maxBytes int, dst io.Writer, closeDst func() error) *stderrRelay {
	r := &stderrRelay{
		pipeR:     pipeR,
		dst:       dst,
		closeDst:  closeDst,
		drainDone: make(chan struct{}),
		max:       maxBytes,
	}
	if dst != nil {
		if closeDst == nil {
			if owned := dupPollableStderrFile(dst); owned != nil {
				r.ownedDst = owned
				r.dst = owned
			}
		}
		r.mirrorCh = make(chan []byte, maxStderrMirrorQueue)
		r.mirrorDone = make(chan struct{})
		go r.mirrorLoop()
	}
	go r.drainLoop()
	return r
}

func (r *stderrRelay) closePipe() {
	r.closePipeOnce.Do(func() {
		_ = r.pipeR.Close()
	})
}

func (r *stderrRelay) drainLoop() {
	defer close(r.drainDone)
	defer func() {
		if r.mirrorCh != nil {
			close(r.mirrorCh)
		}
	}()
	defer r.closePipe()

	buf := make([]byte, 4096)
	for {
		n, err := r.pipeR.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			r.appendTail(chunk)
			if r.mirrorCh != nil && !r.stopped.Load() {
				select {
				case r.mirrorCh <- bytes.Clone(chunk):
				default:
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (r *stderrRelay) mirrorLoop() {
	defer close(r.mirrorDone)
	defer r.closeOwnedDst()
	for chunk := range r.mirrorCh {
		if r.stopped.Load() {
			continue
		}
		if _, err := r.dst.Write(chunk); err != nil {
			r.stopped.Store(true)
		}
	}
}

func (r *stderrRelay) closeOwnedDst() {
	if r.ownedDst == nil {
		return
	}
	r.closeOwnedOnce.Do(func() {
		_ = r.ownedDst.Close()
	})
}

func (r *stderrRelay) interruptOwnedDst() {
	if r.ownedDst == nil {
		return
	}
	_ = r.ownedDst.SetWriteDeadline(time.Now())
	r.closeOwnedDst()
}

func (r *stderrRelay) drainMirrorQueue() {
	if r.mirrorCh == nil {
		return
	}
	for {
		select {
		case _, ok := <-r.mirrorCh:
			if !ok {
				return
			}
		default:
			return
		}
	}
}

func (r *stderrRelay) appendTail(p []byte) {
	if r.max <= 0 || len(p) == 0 {
		return
	}
	r.mu.Lock()
	if len(p) >= r.max {
		r.buf = append(r.buf[:0], p[len(p)-r.max:]...)
	} else {
		if overflow := len(r.buf) + len(p) - r.max; overflow > 0 {
			copy(r.buf, r.buf[overflow:])
			r.buf = r.buf[:len(r.buf)-overflow]
		}
		r.buf = append(r.buf, p...)
	}
	r.mu.Unlock()
}

// interrupt stops mirroring and closes the SDK-owned stderr pipe without
// closing or mutating deadlines on a caller-owned writer such as os.Stderr.
func (r *stderrRelay) interrupt() {
	if r == nil {
		return
	}
	r.interruptOnce.Do(func() {
		r.stopped.Store(true)
		r.closePipe()
	})
}

// finish waits up to grace for child stderr drainage and mirroring to finish
// after the child exits. If a grandchild holds stderr open, finish closes the
// SDK-owned pipe to join the drain goroutine. If a caller-supplied writer stays
// blocked, finish drops remaining queued buffers and interrupts an SDK-owned
// duplicate descriptor (for pollable *os.File pipes/sockets) or invokes
// CloseStderr when provided so the mirror goroutine is joined without touching
// caller deadlines.
func (r *stderrRelay) finish(grace time.Duration) {
	if r == nil {
		return
	}
	deadline := time.Now().Add(grace)
	waitChanBounded(r.drainDone, grace)
	select {
	case <-r.drainDone:
	default:
		r.interrupt()
		waitChanBounded(r.drainDone, closeWaitTimeout)
	}
	if r.mirrorDone == nil {
		return
	}
	rem := time.Until(deadline)
	if rem < 20*time.Millisecond {
		rem = 20 * time.Millisecond
	}
	waitChanBounded(r.mirrorDone, rem)
	select {
	case <-r.mirrorDone:
		r.closeOwnedDst()
		return
	default:
	}
	r.stopped.Store(true)
	r.drainMirrorQueue()
	if r.ownedDst != nil {
		r.interruptOwnedDst()
		waitChanBounded(r.mirrorDone, closeWaitTimeout)
		return
	}
	if r.closeDst != nil {
		r.closeDstOnce.Do(func() { _ = r.closeDst() })
		waitChanBounded(r.mirrorDone, closeWaitTimeout)
	}
}

func (r *stderrRelay) String() string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return string(bytes.TrimSpace(r.buf))
}
