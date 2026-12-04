package host

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// cappedBuffer buffers up to limit bytes written by a subprocess or reader.
// When more than limit bytes are written, it records overflow and optionally
// invokes onOverflow once (for example, to cancel the subprocess context).
type cappedBuffer struct {
	mu         sync.Mutex
	buf        bytes.Buffer
	limit      int
	overflow   bool
	onOverflow func()
}

func newCappedBuffer(limit int, onOverflow func()) *cappedBuffer {
	return &cappedBuffer{limit: limit, onOverflow: onOverflow}
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	var fire func()
	if b.limit <= 0 {
		if len(p) > 0 && !b.overflow {
			b.overflow = true
			fire = b.onOverflow
		}
		b.mu.Unlock()
		if fire != nil {
			fire()
		}
		return len(p), nil
	}
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		take := min(len(p), rem)
		_, _ = b.buf.Write(p[:take])
	}
	if len(p) > rem {
		if !b.overflow {
			b.overflow = true
			fire = b.onOverflow
		}
	}
	b.mu.Unlock()
	if fire != nil {
		fire()
	}
	return len(p), nil
}

func (b *cappedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *cappedBuffer) Overflowed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.overflow
}

// readBoundedTail reads up to maxBytes from the end of path (or from offset
// from when the remaining bytes fit within maxBytes).
func readBoundedTail(path string, from, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	size := st.Size()
	start := from
	if start < 0 || start > size {
		// Log rotated or truncated since from was recorded.
		start = 0
	}
	if size-start > maxBytes {
		start = size - maxBytes
	}
	if start > 0 {
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			return nil, fmt.Errorf("seek %s: %w", path, err)
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return b, nil
}

var (
	errRequestTooBig  = errors.New("request exceeds size limit")
	errRequestTimeout = errors.New("timed out waiting for request")
)

type readDeadlineSetter interface {
	SetReadDeadline(time.Time) error
}

// decodeBoundedJSON reads at most maxBytes of JSON from r within timeout and
// decodes one JSON value into dst. An empty input returns io.EOF.
func decodeBoundedJSON(r io.Reader, maxBytes int64, timeout time.Duration, dst any) error {
	if r == nil {
		return io.EOF
	}
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	b, err := readBoundedBytes(r, maxBytes, timeout)
	if err != nil {
		return err
	}
	if int64(len(b)) > maxBytes {
		return fmt.Errorf("%w (%d bytes)", errRequestTooBig, maxBytes)
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return io.EOF
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return fmt.Errorf("decode request json: %w", err)
	}
	return nil
}

func readAllBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return b, fmt.Errorf("read request: %w", err)
	}
	return b, nil
}

func readBoundedWithDeadline(r io.Reader, ds readDeadlineSetter, maxBytes int64, timeout time.Duration) ([]byte, bool, error) {
	if err := ds.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, false, err
	}
	defer func() { _ = ds.SetReadDeadline(time.Time{}) }()
	b, rerr := readAllBounded(r, maxBytes)
	if errors.Is(rerr, os.ErrDeadlineExceeded) {
		return nil, true, errRequestTimeout
	}
	return b, true, rerr
}

func readBoundedBytes(r io.Reader, maxBytes int64, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		return readAllBounded(r, maxBytes)
	}
	if ds, ok := r.(readDeadlineSetter); ok {
		b, used, err := readBoundedWithDeadline(r, ds, maxBytes, timeout)
		if used {
			return b, err
		}
		if f, isFile := r.(*os.File); isFile && errors.Is(err, os.ErrNoDeadline) {
			if pf, clean := promoteStdioFile(f, true); clean != nil {
				defer clean()
				if pb, pused, perr := readBoundedWithDeadline(pf, pf, maxBytes, timeout); pused {
					return pb, perr
				}
			}
		}
	}
	if f, ok := r.(*os.File); ok {
		// An *os.File without read-deadline support (such as a regular file or
		// an unpromoted blocking descriptor) cannot be woken by Close() once
		// blocked in a kernel read; read synchronously instead of deadlocking
		// in Close(); <-ch.
		if f.SetReadDeadline(time.Time{}) != nil {
			return readAllBounded(f, maxBytes)
		}
	}
	closer, canClose := r.(io.Closer)
	if !canClose {
		// In-memory or non-closable reader (such as *strings.Reader or
		// *bytes.Reader): read synchronously without spawning an unowned
		// goroutine that could leak on timeout.
		return readAllBounded(r, maxBytes)
	}
	type readRes struct {
		b   []byte
		err error
	}
	ch := make(chan readRes, 1)
	go func() {
		b, err := readAllBounded(r, maxBytes)
		ch <- readRes{b: b, err: err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		if errors.Is(res.err, os.ErrDeadlineExceeded) {
			return nil, errRequestTimeout
		}
		return res.b, res.err
	case <-timer.C:
		_ = closer.Close()
		<-ch
		return nil, errRequestTimeout
	}
}
