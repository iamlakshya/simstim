package keyread

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/muesli/cancelreader"
)

// held is a terminal's reader whose read starts, says so, and waits until
// the test lets it go, whatever Cancel does. Cancel works or fails, as on
// some Windows consoles. Close notes, for good, a close during a read.
type held struct {
	cancels bool
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	reading bool
	closed  bool
	// closedWhileReading stays true once a Close came during a Read.
	closedWhileReading bool
}

func newHeld(cancels bool) *held {
	return &held{cancels: cancels, entered: make(chan struct{}, 1), release: make(chan struct{})}
}

func (h *held) letGo() { h.once.Do(func() { close(h.release) }) }

func (h *held) Read([]byte) (int, error) {
	h.mu.Lock()
	h.reading = true
	h.mu.Unlock()
	h.entered <- struct{}{}
	<-h.release
	h.mu.Lock()
	h.reading = false
	h.mu.Unlock()
	return 0, cancelreader.ErrCanceled
}

func (h *held) Cancel() bool { return h.cancels }

func (h *held) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	if h.reading {
		h.closedWhileReading = true
	}
	return nil
}

// Release stops a read that waits, and returns, and closes the reader,
// only once the read has ended. The read is held: in a bubble of its own
// (testing/synctest), Release must still wait when every goroutine is
// blocked, and it ends, with the reader closed, only after the test lets
// the read go. Then For forgets the file. A read that cannot be stopped
// keeps its reader open and stuck: Release says so at once, and again at a
// second call, and For makes no second reader of the file.
func TestReleaseStopsTheReadFirst(t *testing.T) {
	for _, cancels := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			f := tempFile(t)
			src := newHeld(cancels)
			opens := 0
			old := Open
			Open = func(io.Reader) (cancelreader.CancelReader, error) { opens++; return src, nil }
			defer func() { Open = old }()
			r, err := For(f)
			if err != nil {
				t.Fatal(err)
			}
			var releaseDone chan struct{}
			t.Cleanup(func() {
				// Capture the worker before letting its held Read return.
				r.mu.Lock()
				readDone := r.readDone
				r.mu.Unlock()
				src.letGo()
				if releaseDone != nil {
					<-releaseDone
				}
				if readDone != nil {
					<-readDone
				}
				// Release can move the worker's channel into its stuck record.
				readersMu.Lock()
				stuckDone := r.stuckDone
				readersMu.Unlock()
				if stuckDone != nil {
					<-stuckDone
				}
				unstick(f) // Release and its physical Read have both ended.
			})
			ctx, cancel := context.WithCancel(context.Background())
			go func() {
				<-src.entered
				cancel()
			}()
			if _, err := r.ReadKey(ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("the read did not wait: %v", err)
			}
			var returned atomic.Bool
			var got error
			releaseDone = make(chan struct{})
			go func() {
				defer close(releaseDone)
				got = Release(f)
				returned.Store(true)
			}()
			synctest.Wait() // every goroutine waits: the read is held
			src.mu.Lock()
			closed := src.closed
			src.mu.Unlock()
			if cancels && (returned.Load() || closed) {
				t.Fatalf("Release returned %v, and closed the reader %v, while the read was held", returned.Load(), closed)
			}
			if !cancels {
				if !returned.Load() || !errors.Is(got, ErrCannotCancel) || closed {
					t.Fatalf("a read that cannot be stopped: Release returned %v, with %v, closed %v", returned.Load(), got, closed)
				}
				if err := Release(f); !errors.Is(err, ErrCannotCancel) {
					t.Errorf("a second Release of a stuck file: %v", err)
				}
				if _, err := For(f); err == nil || opens != 1 {
					t.Errorf("For of a stuck file: %v, and %d readers made", err, opens)
				}
			}
			src.letGo()
			synctest.Wait()
			src.mu.Lock()
			closed, under := src.closed, src.closedWhileReading
			src.mu.Unlock()
			if under || closed != cancels || cancels && got != nil {
				t.Errorf("cancel works %v: Release returned %v, closed %v, under the read %v", cancels, got, closed, under)
			}
			readersMu.Lock()
			_, kept := readers[f]
			readersMu.Unlock()
			if kept != !cancels {
				t.Errorf("cancel works %v: For kept the file %v", cancels, kept)
			}
		})
	}
}

// noCancelFake is a reader that yields bytes from a channel and whose
// Cancel always reports false, as fallbackCancelReader does.
type noCancelFake struct {
	bytes   chan byte
	entered chan struct{}
	mu      sync.Mutex
	closed  bool
}

func (n *noCancelFake) Read(p []byte) (int, error) {
	if n.entered != nil {
		n.entered <- struct{}{}
	}
	p[0] = <-n.bytes
	return 1, nil
}

func (*noCancelFake) Cancel() bool { return false }

func (n *noCancelFake) Close() error {
	n.mu.Lock()
	n.closed = true
	n.mu.Unlock()
	return nil
}

// Release waits for the read goroutine itself to exit, and checks whether a
// read is still running rather than merely uncollected: a byte that arrived
// after a cancelled ReadKey on a reader that cannot cancel still releases
// cleanly, and a ReadKey that races with Release never steals its end.
func TestReleaseWaitsForTheReadGoroutine(t *testing.T) {
	f1, f2 := tempFile(t), tempFile(t)
	synctest.Test(t, func(t *testing.T) {
		oldOpen := Open
		defer func() { Open = oldOpen }()

		// A read that stayed in flight after ctx ended, then got a byte before
		// Release, is no longer inside Read: Release closes the reader cleanly
		// even when Cancel reports false.
		nc := &noCancelFake{bytes: make(chan byte, 2), entered: make(chan struct{}, 2)}
		Open = func(io.Reader) (cancelreader.CancelReader, error) { return nc, nil }
		r1, err := For(f1)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			<-nc.entered
			cancel()
		}()
		if _, err := r1.ReadKey(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("ReadKey = %v, want context.Canceled", err)
		}
		nc.bytes <- 'x'
		synctest.Wait()
		if err := Release(f1); err != nil {
			t.Fatalf("Release after a completed uncollected read: %v", err)
		}
		nc.mu.Lock()
		closed := nc.closed
		nc.mu.Unlock()
		if !closed {
			t.Error("Release did not close the reader")
		}

		// A ReadKey that still waits when Release runs may take res, and
		// Release still sees the read goroutine exit without timing out.
		src := newFake()
		src.entered = make(chan struct{}, 2)
		Open = func(io.Reader) (cancelreader.CancelReader, error) { return src, nil }
		r2, err := For(f2)
		if err != nil {
			t.Fatal(err)
		}
		readDone := make(chan error, 1)
		go func() {
			_, err := r2.ReadKey(context.Background())
			readDone <- err
		}()
		<-src.entered
		synctest.Wait()
		if err := Release(f2); err != nil {
			t.Fatalf("Release while ReadKey waited: %v", err)
		}
		synctest.Wait()
		select {
		case err := <-readDone:
			if err == nil {
				t.Error("ReadKey succeeded after Release")
			}
		default:
			t.Fatal("ReadKey did not end after Release")
		}
	})
}
