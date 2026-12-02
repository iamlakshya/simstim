package stdioapi

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

type lineWriter struct {
	mu          sync.Mutex
	w           io.Writer
	maxBytes    int
	aborted     atomic.Bool
	abortOnce   sync.Once
	interrupted atomic.Bool
}

func (lw *lineWriter) encodeJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errEncodeMessage, err)
	}
	safe := api.JSONSafe(raw)
	limit := lw.maxBytes
	if limit <= 0 {
		limit = MaxLineBytes
	}
	if len(safe)+1 > limit {
		return nil, fmt.Errorf("%w (%d bytes, limit %d bytes)", errResponseTooLarge, len(safe)+1, limit)
	}
	line := make([]byte, len(safe)+1)
	copy(line, safe)
	line[len(safe)] = '\n'
	return line, nil
}

func (lw *lineWriter) writeLine(line []byte) error {
	if lw.aborted.Load() {
		return errTransportClosed
	}
	lw.mu.Lock()
	defer lw.mu.Unlock()
	if lw.aborted.Load() {
		return errTransportClosed
	}
	if _, err := lw.w.Write(line); err != nil {
		return fmt.Errorf("%w: %w", errTransportWrite, err)
	}
	return nil
}

func (lw *lineWriter) writeJSON(v any) error {
	line, err := lw.encodeJSON(v)
	if err != nil {
		return err
	}
	return lw.writeLine(line)
}

func (lw *lineWriter) abort() bool {
	lw.aborted.Store(true)
	lw.abortOnce.Do(func() {
		lw.interrupted.Store(interruptWriter(lw.w))
	})
	return lw.interrupted.Load()
}

func isTransportWriteError(err error) bool {
	return errors.Is(err, errTransportWrite)
}

func interruptReader(r io.Reader) bool {
	if d, ok := r.(interface{ SetReadDeadline(time.Time) error }); ok {
		if d.SetReadDeadline(time.Now()) == nil {
			return true
		}
	}
	if c, ok := r.(io.Closer); ok {
		_ = c.Close()
		return true
	}
	return false
}

func interruptWriter(w io.Writer) bool {
	interrupted := false
	if d, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		if d.SetWriteDeadline(time.Now()) == nil {
			interrupted = true
		}
	}
	if c, ok := w.(io.Closer); ok {
		_ = c.Close()
		interrupted = true
	}
	return interrupted
}

// readBoundedLine reads one '\n'-delimited line up to maxBytes. When a line
// exceeds maxBytes, it drains up to maxDrain additional bytes looking for '\n'
// (or EOF): if found within maxDrain it returns errLineTooLong so the server
// can reply and continue; otherwise it returns errLineDrainExceeded.
func readBoundedLine(r *bufio.Reader, maxBytes, maxDrain int) ([]byte, error) {
	var buf bytes.Buffer
	oversized := false
	drained := 0

	for {
		chunk, err := r.ReadSlice('\n')
		switch {
		case oversized:
			drained += len(chunk)
		case buf.Len()+len(chunk) > maxBytes:
			oversized = true
			drained = buf.Len() + len(chunk) - maxBytes
			buf.Reset()
		default:
			_, _ = buf.Write(chunk)
		}

		if oversized && drained > maxDrain {
			return nil, errLineDrainExceeded
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err == nil {
			if oversized {
				return nil, errLineTooLong
			}
			return bytes.TrimRight(buf.Bytes(), "\r\n"), nil
		}
		if !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read JSON-RPC line: %w", err)
		}
		if oversized {
			return nil, errLineTooLong
		}
		if buf.Len() == 0 {
			return nil, io.EOF
		}
		return bytes.TrimRight(buf.Bytes(), "\r\n"), nil
	}
}
