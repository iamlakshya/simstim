package keyread

import (
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/muesli/cancelreader"
)

type blockingCloseCancelReader struct {
	entered chan struct{}
	release chan struct{}
}

func (r *blockingCloseCancelReader) Read([]byte) (int, error) { return 0, io.EOF }
func (r *blockingCloseCancelReader) Cancel() bool             { return false }
func (r *blockingCloseCancelReader) Close() error {
	close(r.entered)
	<-r.release
	return nil
}

func TestStuckReaderCloseBarrierSerializesForAndCheckStuck(t *testing.T) {
	t.Run("heldReader closeFn blocks concurrent CheckStuck and For", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "keyread-held-*")
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = Release(f)
			_ = f.Close()
		}()

		oldOpen := Open
		Open = func(io.Reader) (cancelreader.CancelReader, error) {
			return &noopCancelReader{}, nil
		}
		defer func() { Open = oldOpen }()

		done := make(chan struct{})
		close(done)
		inClose := make(chan struct{})
		allowClose := make(chan struct{})
		HoldStuck(f, func() error {
			close(inClose)
			<-allowClose
			return nil
		}, done, errors.New("stuck"))

		g1Done := make(chan error, 1)
		go func() { g1Done <- CheckStuck(f) }()
		<-inClose

		g2Done := make(chan error, 1)
		go func() { g2Done <- CheckStuck(f) }()
		g3Done := make(chan error, 1)
		go func() {
			_, ferr := For(f)
			g3Done <- ferr
		}()

		select {
		case err := <-g2Done:
			t.Fatalf("concurrent CheckStuck returned %v before old closeFn finished", err)
		case err := <-g3Done:
			t.Fatalf("concurrent For returned %v before old closeFn finished", err)
		case <-time.After(40 * time.Millisecond):
		}

		close(allowClose)
		for name, ch := range map[string]chan error{"g1": g1Done, "g2": g2Done, "g3": g3Done} {
			select {
			case err := <-ch:
				if err != nil {
					t.Fatalf("%s returned error: %v", name, err)
				}
			case <-time.After(time.Second):
				t.Fatalf("%s did not finish after closeFn released", name)
			}
		}
	})

	t.Run("stuck Reader src.Close blocks concurrent For", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "keyread-stuck-*")
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = Release(f)
			_ = f.Close()
		}()

		oldOpen := Open
		Open = func(io.Reader) (cancelreader.CancelReader, error) {
			return &noopCancelReader{}, nil
		}
		defer func() { Open = oldOpen }()

		stuckSrc := &blockingCloseCancelReader{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		stuckDone := make(chan struct{})
		close(stuckDone)
		readersMu.Lock()
		readers[f] = &Reader{
			src:       stuckSrc,
			file:      f,
			stuck:     ErrCannotCancel,
			stuckDone: stuckDone,
		}
		readersMu.Unlock()

		g1Done := make(chan error, 1)
		go func() {
			_, ferr := For(f)
			g1Done <- ferr
		}()
		<-stuckSrc.entered

		g2Done := make(chan error, 1)
		go func() {
			_, ferr := For(f)
			g2Done <- ferr
		}()

		select {
		case err := <-g2Done:
			t.Fatalf("concurrent For returned %v while stuck src.Close was still running", err)
		case <-time.After(40 * time.Millisecond):
		}

		close(stuckSrc.release)
		for name, ch := range map[string]chan error{"g1": g1Done, "g2": g2Done} {
			select {
			case err := <-ch:
				if err != nil {
					t.Fatalf("%s returned error: %v", name, err)
				}
			case <-time.After(time.Second):
				t.Fatalf("%s did not finish after stuck src.Close released", name)
			}
		}
	})
}

type noopCancelReader struct{}

func (*noopCancelReader) Read([]byte) (int, error) { return 0, io.EOF }
func (*noopCancelReader) Cancel() bool             { return true }
func (*noopCancelReader) Close() error             { return nil }
