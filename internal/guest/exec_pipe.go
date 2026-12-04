package guest

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// pipeReadGate coordinates post-exit draining on one ctl exec output pipe.
// While the direct child is running, reads block with no deadline. Once the
// direct child is reaped (onReaped), closed pipes (POLLHUP) keep draining all
// buffered bytes to io.EOF regardless of slow readers, whereas pipes still
// held open by a detached descendant bound cumulative post-exit read waits
// (excluding time spent blocked writing to the link stream) and post-exit
// descendant bytes so neither slow readers nor orphan grandchildren hang or
// silently truncate buffered output.
type pipeReadGate struct {
	mu               sync.Mutex
	pipe             *os.File
	grace            time.Duration
	inRead           bool
	reaped           bool
	closed           bool
	postExitReadWait time.Duration
	descendantBytes  int64
}

func (g *pipeReadGate) onReaped() {
	g.mu.Lock()
	g.reaped = true
	if !g.closed && g.inRead && !pipeWritersClosed(g.pipe) {
		rem := max(g.grace-g.postExitReadWait, 0)
		_ = g.pipe.SetReadDeadline(time.Now().Add(rem))
	}
	g.mu.Unlock()
}

func (g *pipeReadGate) close() {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	_ = g.pipe.Close()
	g.mu.Unlock()
}

func (g *pipeReadGate) read(buf []byte) (int, error) {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return 0, os.ErrClosed
	}
	reaped := g.reaped
	writersClosed := false
	var readStart time.Time
	if reaped {
		writersClosed = pipeWritersClosed(g.pipe)
		if writersClosed {
			_ = g.pipe.SetReadDeadline(time.Time{})
		} else {
			rem := g.grace - g.postExitReadWait
			if rem <= 0 || g.descendantBytes >= maxDescendantDrainBytes {
				g.mu.Unlock()
				return 0, os.ErrDeadlineExceeded
			}
			_ = g.pipe.SetReadDeadline(time.Now().Add(rem))
			readStart = time.Now()
		}
	}
	g.inRead = true
	g.mu.Unlock()

	n, err := g.pipe.Read(buf)

	g.mu.Lock()
	g.inRead = false
	if !g.closed && g.reaped {
		_ = g.pipe.SetReadDeadline(time.Time{})
		if reaped && !writersClosed && n > 0 {
			g.descendantBytes += int64(n)
			if elapsed := time.Since(readStart); elapsed > 0 {
				g.postExitReadWait += elapsed
			}
		}
	}
	g.mu.Unlock()
	if err != nil {
		return n, fmt.Errorf("read exec output pipe: %w", err)
	}
	return n, nil
}

func startCtlExecOutputPumps(sw *execStreamWriter, stdoutPipe, stderrPipe *os.File, drainGrace time.Duration) (*sync.WaitGroup, *pipeReadGate, *pipeReadGate) {
	outGate := &pipeReadGate{pipe: stdoutPipe, grace: drainGrace}
	errGate := &pipeReadGate{pipe: stderrPipe, grace: drainGrace}
	var wg sync.WaitGroup
	wg.Add(2)
	pump := func(gate *pipeReadGate, kind byte) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			n, rerr := gate.read(buf)
			if n > 0 {
				if sw.chunk(kind, buf[:n]) != nil {
					gate.close()
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}
	go pump(outGate, api.ExecRecordStdout)
	go pump(errGate, api.ExecRecordStderr)
	return &wg, outGate, errGate
}
