package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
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

// enqueue appends p without blocking the control-frame reader. If queuing p
// would exceed maxBytes (a non-reading command), enqueue aborts and closes
// stdin immediately and returns input_overflow so the caller can report the
// error and tear down the command without stalling.
func (w *execInputWriter) enqueue(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	w.mu.Lock()
	if w.aborted || w.eofSent {
		w.mu.Unlock()
		return nil
	}
	if w.queued+len(p) > w.maxBytes {
		w.aborted = true
		w.queue = nil
		w.queued = 0
		w.cond.Broadcast()
		w.mu.Unlock()
		w.closeTarget()
		return errExecInputOverflow(w.maxBytes)
	}
	w.queue = append(w.queue, p)
	w.queued += len(p)
	w.cond.Signal()
	w.mu.Unlock()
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
	if interruptReader(rawIn) {
		<-inDone
	}
}

const execOutputDrainTimeout = 250 * time.Millisecond

func drainPTYOutput(outErrCh <-chan error, ph *ptyHandle, interruptOut func() bool) error {
	timer := time.NewTimer(execOutputDrainTimeout)
	defer timer.Stop()
	var err error
	select {
	case err = <-outErrCh:
		ph.close()
		return err
	case <-timer.C:
		ph.close()
	}
	// Allow a pump blocked on ptmx.Read to notice ph.close() cleanly; if it
	// remains blocked writing a frame to the client transport, interrupt the
	// output writer before joining.
	grace := time.NewTimer(execOutputDrainTimeout)
	defer grace.Stop()
	select {
	case err = <-outErrCh:
		return err
	case <-grace.C:
		if interruptOut != nil && interruptOut() {
			return <-outErrCh
		}
		return context.DeadlineExceeded
	}
}

func awaitExecPipe(waitCh, outErrCh, errErrCh <-chan error, onPumpFail, closePipes func(), interruptOut func() bool) (waitErr, pumpErr error) {
	waitDone := false
	for !waitDone {
		select {
		case waitErr = <-waitCh:
			waitDone = true
		case perr := <-outErrCh:
			outErrCh = nil
			if perr != nil && pumpErr == nil {
				pumpErr = perr
				onPumpFail()
			}
		case perr := <-errErrCh:
			errErrCh = nil
			if perr != nil && pumpErr == nil {
				pumpErr = perr
				onPumpFail()
			}
		}
	}
	if drainErr := drainPipeOutputs(outErrCh, errErrCh, pumpErr != nil, closePipes, interruptOut); drainErr != nil && pumpErr == nil {
		pumpErr = drainErr
	}
	return waitErr, pumpErr
}

func drainPipeOutputs(outErrCh, errErrCh <-chan error, alreadyClosed bool, closePipes func(), interruptOut func() bool) error {
	if alreadyClosed {
		closePipes()
		return joinPumpErrsBounded(outErrCh, errErrCh, interruptOut)
	}
	var firstErr error
	timer := time.NewTimer(execOutputDrainTimeout)
	defer timer.Stop()
	for outErrCh != nil || errErrCh != nil {
		select {
		case err := <-outErrCh:
			outErrCh = nil
			firstErr = firstNonNil(firstErr, err)
		case err := <-errErrCh:
			errErrCh = nil
			firstErr = firstNonNil(firstErr, err)
		case <-timer.C:
			closePipes()
			return firstNonNil(firstErr, joinPumpErrsBounded(outErrCh, errErrCh, interruptOut))
		}
	}
	return firstErr
}

func joinPumpErrsBounded(outErrCh, errErrCh <-chan error, interruptOut func() bool) error {
	var firstErr error
	grace := time.NewTimer(execOutputDrainTimeout)
	defer grace.Stop()
	for outErrCh != nil || errErrCh != nil {
		select {
		case err := <-outErrCh:
			outErrCh = nil
			firstErr = firstNonNil(firstErr, err)
		case err := <-errErrCh:
			errErrCh = nil
			firstErr = firstNonNil(firstErr, err)
		case <-grace.C:
			if interruptOut != nil && interruptOut() {
				return firstNonNil(firstErr, joinPumpErrs(outErrCh, errErrCh))
			}
			return firstNonNil(firstErr, context.DeadlineExceeded)
		}
	}
	return firstErr
}

func joinPumpErrs(outErrCh, errErrCh <-chan error) error {
	var firstErr error
	for outErrCh != nil || errErrCh != nil {
		select {
		case err := <-outErrCh:
			outErrCh = nil
			firstErr = firstNonNil(firstErr, err)
		case err := <-errErrCh:
			errErrCh = nil
			firstErr = firstNonNil(firstErr, err)
		}
	}
	return firstErr
}

func firstNonNil(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

// openExecPipeTriple wires explicit os.Pipe pairs onto cmd so cmd.Wait never
// closes the parent's read ends while pumpSSHStream is still draining them.
// Callers must invoke closeChild after cmd.Start returns (success or failure).
func openExecPipeTriple(cmd *exec.Cmd) (stdin io.WriteCloser, stdout, stderr io.ReadCloser, closeChild func(), err error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("open ssh-exec stdin: %w", err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return nil, nil, nil, nil, fmt.Errorf("open ssh-exec stdout: %w", err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
		return nil, nil, nil, nil, fmt.Errorf("open ssh-exec stderr: %w", err)
	}
	cmd.Stdin = inR
	cmd.Stdout = outW
	cmd.Stderr = errW
	closeChild = func() {
		_ = inR.Close()
		_ = outW.Close()
		_ = errW.Close()
	}
	return inW, outR, errR, closeChild, nil
}

func pumpSSHStream(src io.Reader, w *proto.Writer, tag byte, isPTY bool, closing *atomic.Bool, errCh chan<- error) {
	buf := make([]byte, 32<<10)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if werr := writeTaggedOutput(w, tag, buf[:n]); werr != nil {
				errCh <- fmt.Errorf("write ssh-exec output: %w", werr)
				return
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) ||
				(closing != nil && closing.Load() && errors.Is(rerr, os.ErrClosed)) ||
				(isPTY && errors.Is(rerr, syscall.EIO)) {
				errCh <- nil
				return
			}
			errCh <- fmt.Errorf("read ssh-exec output: %w", rerr)
			return
		}
	}
}
