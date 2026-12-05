package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	maxDrainRejectBodyBytes         = 64 << 10
	defaultInterceptBodyReadTimeout = 30 * time.Second
	defaultDrainBodyTimeout         = 2 * time.Second
)

type interceptBodyControlKey struct{}

type interceptBodyControl struct {
	w              http.ResponseWriter
	rc             *http.ResponseController
	body           io.Closer
	inspectTimeout time.Duration
	drainTimeout   time.Duration
	onTimeout      func()
	afterFunc      func(time.Duration, func()) func()

	mu            sync.Mutex
	explicitDepth int
	dead          bool
	finished      bool
}

func (s *Server) attachInterceptBodyControl(w http.ResponseWriter, r *http.Request, onTimeout func()) (*http.Request, func()) {
	var inspectTimeout, drainTimeout time.Duration
	if s != nil {
		inspectTimeout = s.bodyReadTimeout
		drainTimeout = s.drainBodyTimeout
	}
	return attachBodyControl(w, r, inspectTimeout, drainTimeout, onTimeout)
}

func attachBodyControl(w http.ResponseWriter, r *http.Request, inspectTimeout, drainTimeout time.Duration, onTimeout func()) (*http.Request, func()) {
	if inspectTimeout <= 0 {
		inspectTimeout = defaultInterceptBodyReadTimeout
	}
	if drainTimeout <= 0 {
		drainTimeout = min(defaultDrainBodyTimeout, inspectTimeout)
	}
	var bodyCloser io.Closer
	if r.Body != nil && r.Body != http.NoBody {
		bodyCloser = r.Body
	}
	bc := &interceptBodyControl{
		w:              w,
		rc:             http.NewResponseController(w),
		body:           bodyCloser,
		inspectTimeout: inspectTimeout,
		drainTimeout:   drainTimeout,
		onTimeout:      onTimeout,
	}
	r = r.WithContext(context.WithValue(r.Context(), interceptBodyControlKey{}, bc))
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &boundedBodyReadCloser{rc: r.Body, bc: bc}
	}
	return r, bc.finish
}

func withBodyReadDeadline(r *http.Request, drain bool, fn func()) {
	if r == nil {
		fn()
		return
	}
	bc, ok := r.Context().Value(interceptBodyControlKey{}).(*interceptBodyControl)
	if !ok || bc == nil {
		fn()
		return
	}
	d := bc.inspectTimeout
	if drain {
		d = bc.drainTimeout
	}
	bc.withDeadline(d, fn)
}

func (bc *interceptBodyControl) finish() {
	if bc == nil {
		return
	}
	bc.mu.Lock()
	bc.finished = true
	bc.mu.Unlock()
}

func (bc *interceptBodyControl) markDead() {
	if bc == nil {
		return
	}
	bc.mu.Lock()
	defer bc.mu.Unlock()
	if bc.finished {
		return
	}
	bc.dead = true
	if bc.rc != nil {
		_ = bc.rc.SetReadDeadline(time.Unix(1, 0))
	}
}

func (bc *interceptBodyControl) isDead() bool {
	if bc == nil {
		return false
	}
	bc.mu.Lock()
	dead := bc.dead && !bc.finished
	bc.mu.Unlock()
	return dead
}

func (bc *interceptBodyControl) withDeadline(d time.Duration, fn func()) {
	if bc == nil || d <= 0 {
		fn()
		return
	}
	bc.mu.Lock()
	bc.explicitDepth++
	bc.mu.Unlock()
	defer func() {
		bc.mu.Lock()
		bc.explicitDepth--
		bc.mu.Unlock()
	}()
	stop := bc.arm(d)
	defer func() {
		stop()
		if bc.isDead() && bc.w != nil {
			bc.w.Header().Set("Connection", "close")
		}
	}()
	fn()
}

func (bc *interceptBodyControl) arm(d time.Duration) func() {
	if bc == nil || d <= 0 {
		return func() {}
	}
	bc.mu.Lock()
	if bc.finished || bc.dead {
		bc.mu.Unlock()
		return func() {}
	}
	deadline := time.Now().Add(d)
	if bc.rc != nil {
		if err := bc.rc.SetReadDeadline(deadline); err == nil {
			bc.mu.Unlock()
			return func() { bc.disarmReadDeadline(deadline) }
		}
	}
	bc.mu.Unlock()
	return bc.armFallbackTimer(d)
}

func (bc *interceptBodyControl) disarmReadDeadline(deadline time.Time) {
	bc.mu.Lock()
	defer bc.mu.Unlock()
	if bc.finished {
		return
	}
	if bc.dead || !time.Now().Before(deadline) {
		bc.dead = true
		_ = bc.rc.SetReadDeadline(time.Unix(1, 0))
		return
	}
	_ = bc.rc.SetReadDeadline(time.Time{})
}

func (bc *interceptBodyControl) startTimer(d time.Duration, fn func()) func() {
	if bc.afterFunc != nil {
		return bc.afterFunc(d, fn)
	}
	timer := time.AfterFunc(d, fn)
	return func() { timer.Stop() }
}

func (bc *interceptBodyControl) armFallbackTimer(d time.Duration) func() {
	var done bool
	stopTimer := bc.startTimer(d, func() {
		bc.mu.Lock()
		if done || bc.finished {
			bc.mu.Unlock()
			return
		}
		bc.dead = true
		body := bc.body
		onTimeout := bc.onTimeout
		bc.mu.Unlock()
		if onTimeout != nil {
			onTimeout()
		}
		if body != nil {
			_ = body.Close()
		}
	})
	return func() {
		bc.mu.Lock()
		done = true
		bc.mu.Unlock()
		stopTimer()
	}
}

type boundedBodyReadCloser struct {
	rc io.ReadCloser
	bc *interceptBodyControl
}

func (b *boundedBodyReadCloser) Read(p []byte) (int, error) {
	b.bc.mu.Lock()
	inExplicit := b.bc.explicitDepth > 0
	b.bc.mu.Unlock()
	if inExplicit {
		n, err := b.rc.Read(p)
		if isTimeoutErr(err) {
			b.bc.markDead()
		}
		return n, err //nolint:wrapcheck // preserve io.EOF and net.Error directly
	}
	stop := b.bc.arm(b.bc.inspectTimeout)
	n, err := b.rc.Read(p)
	if isTimeoutErr(err) {
		b.bc.markDead()
	}
	stop()
	return n, err //nolint:wrapcheck // preserve io.EOF and net.Error directly
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (b *boundedBodyReadCloser) Close() error {
	b.bc.mu.Lock()
	inExplicit := b.bc.explicitDepth > 0
	b.bc.mu.Unlock()
	if inExplicit {
		err := b.rc.Close()
		if isTimeoutErr(err) {
			b.bc.markDead()
		}
		return err //nolint:wrapcheck // preserve underlying close error
	}
	var err error
	b.bc.withDeadline(b.bc.drainTimeout, func() {
		err = b.rc.Close()
		if isTimeoutErr(err) {
			b.bc.markDead()
		}
	})
	return err //nolint:wrapcheck // preserve underlying close error
}

// closeRejectedBody closes an unread or partially read rejected request body
// under the short drain deadline so a client withholding body bytes cannot
// stall net/http's body-drain close path indefinitely.
func closeRejectedBody(r *http.Request) {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return
	}
	withBodyReadDeadline(r, true, func() {
		_ = r.Body.Close()
	})
}

// drainSmallBody reads and discards a small known-length request body before
// replying with 403/400 on HTTP/1.1 so closing the connection sends a clean
// TCP FIN rather than a TCP RST that can hide the refusal from strict clients.
func drainSmallBody(r *http.Request) {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return
	}
	if r.ContentLength > 0 && r.ContentLength <= maxDrainRejectBodyBytes {
		withBodyReadDeadline(r, true, func() {
			_, _ = io.CopyN(io.Discard, r.Body, r.ContentLength)
		})
	}
}
