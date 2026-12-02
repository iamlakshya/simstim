package ring

import "sync"

// TailBuffer keeps at most limit trailing bytes written to it safely across
// concurrent goroutines. Non-positive limits discard all writes without
// panicking.
type TailBuffer struct {
	mu    sync.Mutex
	limit int
	buf   []byte
}

// NewTailBuffer constructs a TailBuffer capped at limit trailing bytes.
// Negative limits are clamped to 0.
func NewTailBuffer(limit int) *TailBuffer {
	return &TailBuffer{limit: max(limit, 0)}
}

// Write retains the trailing bytes of p within the buffer limit and always
// reports len(p), nil so subprocess stderr/stdout writes never block.
func (b *TailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if b.limit <= 0 || n == 0 {
		return n, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if n >= b.limit {
		b.buf = append(b.buf[:0], p[n-b.limit:]...)
		return n, nil
	}
	if excess := len(b.buf) + n - b.limit; excess > 0 {
		copy(b.buf, b.buf[excess:])
		b.buf = b.buf[:len(b.buf)-excess]
	}
	b.buf = append(b.buf, p...)
	return n, nil
}

// String returns the retained trailing bytes as a string.
func (b *TailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}
