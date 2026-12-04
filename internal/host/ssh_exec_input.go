package host

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/pty"
)

// execInputMaxBytes caps buffered stdin/PTY bytes queued ahead of a slow or
// non-reading command so TEvent signals, TDetach and stream EOF remain
// responsive without unbounded memory growth.
const execInputMaxBytes = 4 << 20 // 4 MiB

// ptyHandle wraps the PTY master file descriptor so close never waits behind a
// blocked Write (os.File uses internal poll.FD synchronisation to interrupt
// concurrent Write/Read calls on Close).
type ptyHandle struct {
	f         *os.File
	closed    atomic.Bool
	closeOnce sync.Once
}

func (p *ptyHandle) write(b []byte) error {
	if p.closed.Load() {
		return os.ErrClosed
	}
	if _, err := p.f.Write(b); err != nil {
		return fmt.Errorf("write ssh-exec PTY: %w", err)
	}
	return nil
}

func (p *ptyHandle) resize(cols, rows uint16) {
	if p.closed.Load() {
		return
	}
	_ = pty.Setsize(p.f, &pty.Winsize{Cols: cols, Rows: rows})
}

func (p *ptyHandle) close() {
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		_ = p.f.Close()
	})
}

// execInputWriter decouples proto frame reading from potentially blocking
// stdin/PTY writes so signal and detach frames are acted on immediately even
// when the command stops reading input.
type execInputWriter struct {
	writeFn   func([]byte) error
	closeFn   func()
	closeOnce sync.Once
	maxBytes  int

	mu      sync.Mutex
	cond    *sync.Cond
	queue   [][]byte
	queued  int
	eofSent bool
	aborted bool
	done    chan struct{}
}

func newExecInputWriter(writeFn func([]byte) error, closeFn func()) *execInputWriter {
	w := &execInputWriter{
		writeFn:  writeFn,
		closeFn:  closeFn,
		maxBytes: execInputMaxBytes,
		done:     make(chan struct{}),
	}
	w.cond = sync.NewCond(&w.mu)
	go w.loop()
	return w
}

func (w *execInputWriter) closeTarget() {
	if w.closeFn == nil {
		return
	}
	w.closeOnce.Do(w.closeFn)
}

func errExecInputOverflow(maxBytes int) *proto.Error {
	return UserError("input_overflow",
		fmt.Sprintf("command stdin buffer exceeded %d bytes", maxBytes),
		"Wait for the command to read input or reduce the input rate.")
}

func (w *execInputWriter) enqueue(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.aborted || w.eofSent {
		return nil
	}
	if w.queued+len(p) > w.maxBytes {
		w.aborted = true
		w.queue = nil
		w.queued = 0
		w.cond.Broadcast()
		return errExecInputOverflow(w.maxBytes)
	}
	w.queue = append(w.queue, p)
	w.queued += len(p)
	w.cond.Signal()
	return nil
}

func (w *execInputWriter) closeEOF() {
	w.mu.Lock()
	w.eofSent = true
	w.cond.Broadcast()
	w.mu.Unlock()
}

func (w *execInputWriter) abort() {
	w.mu.Lock()
	w.aborted = true
	w.queue = nil
	w.queued = 0
	w.cond.Broadcast()
	w.mu.Unlock()
	w.closeTarget()
	<-w.done
}

func (w *execInputWriter) loop() {
	defer close(w.done)
	for {
		w.mu.Lock()
		for len(w.queue) == 0 && !w.aborted && !w.eofSent {
			w.cond.Wait()
		}
		if w.aborted || (len(w.queue) == 0 && w.eofSent) {
			w.mu.Unlock()
			w.closeTarget()
			return
		}
		chunk := w.queue[0]
		w.queue[0] = nil
		w.queue = w.queue[1:]
		w.mu.Unlock()

		err := w.writeFn(chunk)

		w.mu.Lock()
		if !w.aborted {
			w.queued -= len(chunk)
			if w.queued < 0 {
				w.queued = 0
			}
		}
		if err != nil {
			w.aborted = true
			w.queue = nil
			w.queued = 0
		}
		stop := w.aborted
		w.cond.Broadcast()
		w.mu.Unlock()
		if stop {
			w.closeTarget()
			return
		}
	}
}

func pumpSSHPTYInput(r *bufio.Reader, ph *ptyHandle, inW *execInputWriter, ep *execProcess, cancel context.CancelFunc, onOverflow func(error), done chan<- struct{}) {
	defer close(done)
	for {
		f, rerr := proto.Read(r)
		if rerr != nil {
			ep.killGroup()
			cancel()
			ph.close()
			inW.abort()
			return
		}
		switch f.Type {
		case proto.TInput:
			if len(f.Payload) > 0 {
				if err := inW.enqueue(f.Payload); err != nil {
					if onOverflow != nil {
						onOverflow(err)
					}
					ep.killGroup()
					cancel()
					ph.close()
					inW.abort()
					return
				}
			}
		case proto.TResize:
			resizeSSHPTY(ph, f.Payload)
		case proto.TEvent:
			ep.signalPayload(f.Payload)
		case proto.TDetach:
			ep.killGroup()
			cancel()
			ph.close()
			inW.abort()
			return
		default:
		}
	}
}

func resizeSSHPTY(ph *ptyHandle, payload []byte) {
	var rs proto.Resize
	if json.Unmarshal(payload, &rs) != nil || rs.Cols <= 0 || rs.Rows <= 0 {
		return
	}
	cols, rows := clampExecSize(rs.Cols, rs.Rows)
	ph.resize(cols, rows)
}

func pumpSSHPipeInput(r *bufio.Reader, inW *execInputWriter, ep *execProcess, cancel context.CancelFunc, onOverflow func(error), done chan<- struct{}) {
	defer close(done)
	for {
		f, rerr := proto.Read(r)
		if rerr != nil {
			inW.abort()
			ep.killGroup()
			cancel()
			return
		}
		switch f.Type {
		case proto.TInput:
			if len(f.Payload) == 0 {
				inW.closeEOF()
				continue
			}
			if err := inW.enqueue(f.Payload); err != nil {
				if onOverflow != nil {
					onOverflow(err)
				}
				ep.killGroup()
				cancel()
				inW.abort()
				return
			}
		case proto.TDetach:
			inW.abort()
		case proto.TEvent:
			ep.signalPayload(f.Payload)
		default:
		}
	}
}

func finishExecInput(rawIn io.Reader, inDone <-chan struct{}, afterEnd func()) {
	if afterEnd != nil {
		afterEnd()
		<-inDone
		return
	}
	select {
	case <-inDone:
		return
	default:
	}
	if interruptExecInput(rawIn) {
		<-inDone
	}
}

func interruptExecInput(rawIn io.Reader) bool {
	if rawIn == nil {
		return false
	}
	if rd, ok := rawIn.(interface{ SetReadDeadline(time.Time) error }); ok {
		if rd.SetReadDeadline(time.Now()) == nil {
			return true
		}
	}
	if d, ok := rawIn.(interface{ SetDeadline(time.Time) error }); ok {
		if d.SetDeadline(time.Now()) == nil {
			return true
		}
	}
	if _, isFile := rawIn.(*os.File); isFile {
		// An *os.File whose read deadline failed is not pollable; Close() will
		// not wake a blocked kernel read, so waiting on <-inDone would deadlock.
		return false
	}
	if c, ok := rawIn.(io.Closer); ok {
		_ = c.Close()
		return true
	}
	return false
}
