package sdk

import (
	"bytes"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// stderrRelay reads the child process's stderr pipe into a bounded in-memory
// tail buffer and optionally mirrors every chunk to a caller-supplied writer.
// Owning the pipe explicitly keeps cmd.Wait independent of slow or unread
// caller stderr writers so Client.Close always stays bounded.
type stderrRelay struct {
	pipeR *os.File
	dst   io.Writer
	done  chan struct{}

	interruptOnce sync.Once
	stopped       atomic.Bool

	mu  sync.Mutex
	max int
	buf []byte
}

func startStderrRelay(pipeR *os.File, maxBytes int, dst io.Writer) *stderrRelay {
	r := &stderrRelay{
		pipeR: pipeR,
		dst:   dst,
		done:  make(chan struct{}),
		max:   maxBytes,
	}
	go r.run()
	return r
}

func (r *stderrRelay) run() {
	defer close(r.done)
	defer r.pipeR.Close()
	buf := make([]byte, 4096)
	for {
		n, err := r.pipeR.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			r.appendTail(chunk)
			if r.dst != nil && !r.stopped.Load() {
				_, _ = r.dst.Write(chunk)
			}
		}
		if err != nil {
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

// interrupt stops mirroring and wakes any blocked stderr pipe read or pollable
// mirror write without closing a caller-owned writer such as os.Stderr.
func (r *stderrRelay) interrupt() {
	if r == nil {
		return
	}
	r.interruptOnce.Do(func() {
		r.stopped.Store(true)
		_ = r.pipeR.Close()
		if d, ok := r.dst.(interface{ SetWriteDeadline(time.Time) error }); ok {
			_ = d.SetWriteDeadline(time.Now())
		}
	})
}

// finish waits up to grace for stderr mirroring to reach EOF after the child
// exits, then interrupts any stalled mirror write so shutdown never hangs.
func (r *stderrRelay) finish(grace time.Duration) {
	if r == nil {
		return
	}
	waitChanBounded(r.done, grace)
	select {
	case <-r.done:
		return
	default:
	}
	r.interrupt()
	waitChanBounded(r.done, 50*time.Millisecond)
}

func (r *stderrRelay) String() string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return string(bytes.TrimSpace(r.buf))
}
