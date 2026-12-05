package keyread

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/muesli/cancelreader"
)

// fake is a terminal that gives the bytes a test writes, one Read at a
// time.
type fake struct {
	bytes chan byte
	// entered, if set, gets a value as each Read starts.
	entered  chan struct{}
	cancel   chan struct{}
	once     sync.Once
	mu       sync.Mutex
	reads    int
	canceled bool
	closed   bool
}

func newFake() *fake { return &fake{bytes: make(chan byte, 64), cancel: make(chan struct{})} }

func (f *fake) write(s string) {
	for i := range len(s) {
		f.bytes <- s[i]
	}
}

func (f *fake) Read(p []byte) (int, error) {
	f.mu.Lock()
	f.reads++
	entered := f.entered
	f.mu.Unlock()
	if entered != nil {
		entered <- struct{}{}
	}
	select {
	case b := <-f.bytes:
		// One byte, and then what else has come, as a terminal gives it.
		p[0] = b
		n := 1
		for n < len(p) {
			select {
			case b := <-f.bytes:
				p[n] = b
				n++
				continue
			default:
			}
			break
		}
		return n, nil
	case <-f.cancel:
		return 0, cancelreader.ErrCanceled
	}
}

func (f *fake) Cancel() bool {
	f.once.Do(func() { close(f.cancel) })
	f.mu.Lock()
	f.canceled = true
	f.mu.Unlock()
	return true
}

func (f *fake) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

// touched reports whether the fake was cancelled or closed.
func (f *fake) touched() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.canceled || f.closed
}

// keys reads n keys.
func keys(t *testing.T, r *Reader, n int) []Key {
	t.Helper()
	var out []Key
	for range n {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		k, err := r.ReadKey(ctx)
		cancel()
		if err != nil {
			t.Fatalf("after %v: %v", out, err)
		}
		out = append(out, k)
	}
	return out
}

// started waits until n reads of src have started, and reports whether
// they did within five seconds.
func started(src *fake, n int) bool {
	for range n {
		select {
		case <-src.entered:
		case <-time.After(5 * time.Second):
			return false
		}
	}
	return true
}

// first is the key that got gives within five seconds.
func first(t *testing.T, got chan Key, what string) Key {
	t.Helper()
	select {
	case k := <-got:
		return k
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: no key came", what)
		return Key{}
	}
}

// For makes one reader for a file, however many questions read it: on
// Windows a new reader flushes the console's input, and the second answer
// of one write would be lost.
func TestForMakesOneReaderForEachFile(t *testing.T) {
	src := newFake()
	opens := 0
	old := Open
	// Like the Windows reader, a new reader flushes what waits in the
	// console.
	Open = func(io.Reader) (cancelreader.CancelReader, error) {
		opens++
		for len(src.bytes) > 0 {
			<-src.bytes
		}
		return src, nil
	}
	defer func() { Open = old }()
	f := tempFile(t)
	r, err := For(f)
	if err != nil {
		t.Fatal(err)
	}
	_ = r
	src.write("y\rn\r")
	for _, want := range []rune{'y', 'n'} {
		r, err := For(f)
		if err != nil {
			t.Fatal(err)
		}
		if k := keys(t, r, 2); k[0] != (Key{Kind: Rune, Rune: want}) || k[1].Kind != Enter {
			t.Fatalf("answer %c: %+v", want, k)
		}
	}
	if opens != 1 {
		t.Errorf("made %d readers for one file, want 1", opens)
	}
}

// The first For of a terminal saves its state before it makes the reader,
// which on Windows changes the console's modes (prepareConsole). After each
// prompt, the restore puts back that first state: what the reader and the
// raw mode changed is undone.
func TestRestoreGoesBackToTheFirstState(t *testing.T) {
	src := newFake()
	mode := "cooked"
	oldOpen, oldSave, oldRaw := Open, saveState, makeRaw
	defer func() { Open, saveState, makeRaw = oldOpen, oldSave, oldRaw }()
	saveState = func(int) (func() error, error) {
		saved := mode
		return func() error { mode = saved; return nil }, nil
	}
	Open = func(io.Reader) (cancelreader.CancelReader, error) {
		mode = "changed by the reader"
		return src, nil
	}
	makeRaw = func(int) error { mode = "raw"; return nil }
	f := tempFile(t)
	for _, answer := range []string{"y\r", "n\r"} {
		r, err := For(f)
		if err != nil {
			t.Fatal(err)
		}
		restore, err := r.Raw()
		if err != nil || mode != "raw" {
			t.Fatalf("Raw: %v, the terminal is %s", err, mode)
		}
		src.write(answer)
		keys(t, r, 2)
		if err := restore(); err != nil {
			t.Fatal(err)
		}
		if mode != "cooked" {
			t.Errorf("after the prompt %q the terminal is %s, want cooked", answer, mode)
		}
	}
	// A reader of what is not a terminal has no raw mode.
	if _, err := New(src).Raw(); err == nil {
		t.Error("Raw of a reader that is not of a terminal did not fail")
	}
}

// tempFile is a file for For, in a folder of the test. Its Reader is
// released, and it is closed, before the folder goes: Windows cannot remove
// a file that is open.
func tempFile(t *testing.T) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "tty")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// A read that Release could not stop may still use f: then f stays
		// open, and the test leaks it rather than close it under the read.
		if Release(f) == nil {
			_ = f.Close()
		}
	})
	return f
}

// unstick forgets the stuck Reader of f, once the test has made sure that
// its read has ended, so that f may close.
func unstick(f *os.File) {
	readersMu.Lock()
	defer readersMu.Unlock()
	delete(readers, f)
	delete(heldReaders, f)
}

// A reader that fails after it changed the terminal's modes, as Windows'
// can after prepareConsole, leaves the terminal as it was.
func TestAFailedOpenRestoresTheFirstState(t *testing.T) {
	mode := "cooked"
	oldOpen, oldSave := Open, saveState
	defer func() { Open, saveState = oldOpen, oldSave }()
	saveState = func(int) (func() error, error) {
		saved := mode
		return func() error { mode = saved; return nil }, nil
	}
	Open = func(io.Reader) (cancelreader.CancelReader, error) {
		mode = "changed by the reader"
		return nil, errors.New("no event for the console")
	}
	if _, err := For(tempFile(t)); err == nil {
		t.Fatal("For did not fail")
	}
	if mode != "cooked" {
		t.Errorf("after a failed open the terminal is %s, want cooked", mode)
	}
}

// Raw's restore runs once: a deferred call after the one in order changes
// nothing that came after the first.
func TestRawRestoresOnce(t *testing.T) {
	src := newFake()
	restores := 0
	oldOpen, oldSave, oldRaw := Open, saveState, makeRaw
	defer func() { Open, saveState, makeRaw = oldOpen, oldSave, oldRaw }()
	saveState = func(int) (func() error, error) { return func() error { restores++; return nil }, nil }
	Open = func(io.Reader) (cancelreader.CancelReader, error) { return src, nil }
	makeRaw = func(int) error { return nil }
	r, err := For(tempFile(t))
	if err != nil {
		t.Fatal(err)
	}
	restore, err := r.Raw()
	if err != nil {
		t.Fatal(err)
	}
	_ = restore()
	_ = restore()
	if restores != 1 {
		t.Errorf("the restore ran %d times, want 1", restores)
	}
}
