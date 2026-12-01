package sshserve

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type failingWriteChannel struct {
	mu          sync.Mutex
	exitStatus  uint32
	hasExit     bool
	writeErr    error
	closed      atomic.Bool
	stdinR      *io.PipeReader
	stdinW      *io.PipeWriter
	stderrWrite io.Writer
}

func newFailingWriteChannel(writeErr error) *failingWriteChannel {
	r, w := io.Pipe()
	return &failingWriteChannel{
		writeErr:    writeErr,
		stdinR:      r,
		stdinW:      w,
		stderrWrite: io.Discard,
	}
}

func (c *failingWriteChannel) Read(p []byte) (int, error) { return c.stdinR.Read(p) }
func (c *failingWriteChannel) Write([]byte) (int, error)  { return 0, c.writeErr }
func (c *failingWriteChannel) Close() error {
	c.closed.Store(true)
	_ = c.stdinR.Close()
	_ = c.stdinW.Close()
	return nil
}
func (c *failingWriteChannel) CloseWrite() error { return nil }
func (c *failingWriteChannel) SendRequest(name string, _ bool, payload []byte) (bool, error) {
	if name == "exit-status" && len(payload) == 4 {
		c.mu.Lock()
		c.exitStatus = binary.BigEndian.Uint32(payload)
		c.hasExit = true
		c.mu.Unlock()
	}
	return true, nil
}
func (c *failingWriteChannel) Stderr() io.ReadWriter {
	return struct {
		io.Reader
		io.Writer
	}{io.LimitReader(nil, 0), c.stderrWrite}
}

// dualPipeExec models an ExecStream whose single producer writes to stdout and
// stderr pipes and whose Close only signals shutdown without closing outR/errR.
type dualPipeExec struct {
	inR, outR, errR *io.PipeReader
	inW, outW, errW *io.PipeWriter
	done            chan struct{}
	closed          atomic.Bool
	closeOnce       sync.Once
}

func newDualPipeExec() *dualPipeExec {
	ir, iw := io.Pipe()
	or, ow := io.Pipe()
	er, ew := io.Pipe()
	e := &dualPipeExec{
		inR: ir, inW: iw,
		outR: or, outW: ow,
		errR: er, errW: ew,
		done: make(chan struct{}),
	}
	go func() {
		defer close(e.done)
		defer e.errW.Close()
		defer e.outW.Close()
		// First write triggers ch.Write error; second write blocks unless outR is closed.
		if _, err := e.outW.Write([]byte("chunk-1")); err != nil {
			return
		}
		_, _ = e.outW.Write([]byte("chunk-2"))
	}()
	return e
}

func (e *dualPipeExec) Stdin() io.WriteCloser { return e.inW }
func (e *dualPipeExec) Stdout() io.Reader     { return e.outR }
func (e *dualPipeExec) Stderr() io.Reader     { return e.errR }
func (e *dualPipeExec) Resize(int, int) error { return nil }
func (e *dualPipeExec) Signal(string) error   { return nil }
func (e *dualPipeExec) Wait() (int, error) {
	<-e.done
	return 0, nil
}
func (e *dualPipeExec) Close() error {
	e.closed.Store(true)
	e.closeOnce.Do(func() {
		_ = e.inR.Close()
		_ = e.inW.Close()
	})
	return nil
}

func TestPumpExecUnblocksOnStdoutWriteError(t *testing.T) {
	ch := newFailingWriteChannel(errors.New("channel write failed"))
	es := newDualPipeExec()
	t.Cleanup(func() {
		_ = es.outR.Close()
		_ = es.errR.Close()
		_ = es.Close()
		_ = ch.Close()
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		pumpExec(ch, es)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pumpExec deadlocked waiting for sibling output pump after stdout write failure")
	}
	if !es.closed.Load() {
		t.Fatal("pumpExec did not close ExecStream on stdout write failure")
	}
	ch.mu.Lock()
	hasExit, status := ch.hasExit, ch.exitStatus
	ch.mu.Unlock()
	if hasExit && status == 0 {
		t.Fatalf("pumpExec reported exit status 0 after output copy failure, want non-zero")
	}
}
