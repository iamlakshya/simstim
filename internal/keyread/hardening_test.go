package keyread

import (
	"context"
	"errors"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/muesli/cancelreader"
)

type bytesAndErrReader struct {
	chunks []struct {
		data []byte
		err  error
	}
	idx   int
	calls atomic.Int32
	block chan struct{}
}

func (r *bytesAndErrReader) Read(p []byte) (int, error) {
	i := r.idx
	r.calls.Add(1)
	if i < len(r.chunks) {
		r.idx++
		n := copy(p, r.chunks[i].data)
		return n, r.chunks[i].err
	}
	<-r.block
	return 0, io.EOF
}

func (r *bytesAndErrReader) Cancel() bool {
	select {
	case <-r.block:
	default:
		close(r.block)
	}
	return true
}

func (r *bytesAndErrReader) Close() error {
	r.Cancel()
	return nil
}

func TestTookPreservesErrorAlongsideBytes(t *testing.T) {
	sentinel := errors.New("terminal disconnected")

	t.Run("single byte read with error", func(t *testing.T) {
		src := &bytesAndErrReader{
			chunks: []struct {
				data []byte
				err  error
			}{{data: []byte("a"), err: sentinel}},
			block: make(chan struct{}),
		}
		defer src.Close()
		r := New(src)

		k, err := r.ReadKey(context.Background())
		if err != nil || k != (Key{Kind: Rune, Rune: 'a'}) {
			t.Fatalf("first ReadKey = (%+v, %v), want Rune 'a'", k, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err = r.ReadKey(ctx)
		if !errors.Is(err, sentinel) {
			t.Fatalf("second ReadKey err = %v, want %v", err, sentinel)
		}
		if got := src.calls.Load(); got != 1 {
			t.Fatalf("src.Read calls = %d, want 1 (must not start another read)", got)
		}
	})

	t.Run("paste block with trailing byte and error", func(t *testing.T) {
		src := &bytesAndErrReader{
			chunks: []struct {
				data []byte
				err  error
			}{
				{data: []byte{0x1b}},
				{data: []byte("[")},
				{data: []byte("2")},
				{data: []byte("0")},
				{data: []byte("0")},
				{data: []byte("~")},
				{data: []byte("hello\x1b[201~z"), err: sentinel},
			},
			block: make(chan struct{}),
		}
		defer src.Close()
		r := New(src)

		k1, err := r.ReadKey(context.Background())
		if err != nil || k1 != (Key{Kind: Paste, Text: "hello"}) {
			t.Fatalf("first ReadKey = (%+v, %v), want Paste hello", k1, err)
		}
		k2, err := r.ReadKey(context.Background())
		if err != nil || k2 != (Key{Kind: Rune, Rune: 'z'}) {
			t.Fatalf("second ReadKey = (%+v, %v), want Rune 'z'", k2, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err = r.ReadKey(ctx)
		if !errors.Is(err, sentinel) {
			t.Fatalf("third ReadKey err = %v, want %v", err, sentinel)
		}
		if got := src.calls.Load(); got != 7 {
			t.Fatalf("src.Read calls = %d, want 7", got)
		}
	})
}

type slowCancelReader struct {
	started   chan struct{}
	unblock   chan struct{}
	canceled  chan struct{}
	closedCnt atomic.Int32
}

func (r *slowCancelReader) Read([]byte) (int, error) {
	select {
	case <-r.started:
	default:
		close(r.started)
	}
	<-r.unblock
	return 0, cancelreader.ErrCanceled
}

func (r *slowCancelReader) Cancel() bool {
	select {
	case <-r.canceled:
	default:
		close(r.canceled)
	}
	return true
}

func (r *slowCancelReader) Close() error {
	r.closedCnt.Add(1)
	return nil
}

func TestReleaseAndForSerializeWithoutDoubleCloseOrStaleReader(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "tty-*")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	origOpen := Open
	origSave := saveState
	t.Cleanup(func() {
		Open = origOpen
		saveState = origSave
		_ = Release(f)
	})
	saveState = func(int) (func() error, error) { return func() error { return nil }, nil }

	first := &slowCancelReader{
		started:  make(chan struct{}),
		unblock:  make(chan struct{}),
		canceled: make(chan struct{}),
	}
	second := &slowCancelReader{
		started:  make(chan struct{}),
		unblock:  make(chan struct{}),
		canceled: make(chan struct{}),
	}
	var openCalls atomic.Int32
	Open = func(io.Reader) (cancelreader.CancelReader, error) {
		if openCalls.Add(1) == 1 {
			return first, nil
		}
		return second, nil
	}

	r1, err := For(f)
	if err != nil {
		t.Fatalf("first For: %v", err)
	}
	// Put a read in flight on r1 so Release waits on first.unblock.
	readCtx, readCancel := context.WithCancel(context.Background())
	go func() { _, _ = r1.ReadKey(readCtx) }()
	<-first.started
	readCancel()

	rel1Done := make(chan error, 1)
	go func() { rel1Done <- Release(f) }()
	<-first.canceled

	// Concurrent Release and For must wait for rel1 to finish, not race or
	// double-close first or hand back the closing r1.
	rel2Done := make(chan error, 1)
	go func() { rel2Done <- Release(f) }()
	forDone := make(chan *Reader, 1)
	go func() {
		r2, ferr := For(f)
		if ferr != nil {
			t.Errorf("concurrent For: %v", ferr)
		}
		forDone <- r2
	}()

	time.Sleep(30 * time.Millisecond)
	select {
	case err := <-rel2Done:
		t.Fatalf("concurrent Release finished before first Release stopped read: %v", err)
	case r2 := <-forDone:
		t.Fatalf("concurrent For returned %p before first Release finished", r2)
	default:
	}

	close(first.unblock)
	if err := <-rel1Done; err != nil {
		t.Fatalf("first Release: %v", err)
	}
	if err := <-rel2Done; err != nil {
		t.Fatalf("second Release: %v", err)
	}
	r2 := <-forDone
	if r2 == r1 {
		t.Fatal("concurrent For handed back the closing reader")
	}
	if got := first.closedCnt.Load(); got != 1 {
		t.Fatalf("first CancelReader.Close count = %d, want 1", got)
	}
	close(second.unblock)
	if err := Release(f); err != nil {
		t.Fatalf("final Release: %v", err)
	}
}
