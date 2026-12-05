package cli

import (
	"io"
	"os"
	"sync"

	"github.com/muesli/cancelreader"

	"github.com/iamlakshya/simstim/internal/keyread"
	"github.com/iamlakshya/simstim/internal/keys"
)

// newKeyReader opens a terminal for the key tester and the terminal check,
// so that a cancel can stop a read that waits. Tests replace it. A
// question never uses it: it reads through keyread.For.
var newKeyReader = func(f *os.File) (cancelreader.CancelReader, error) { return cancelreader.NewReader(f) }

// inputOf is in as a reader whose waiting read a cancel may stop: one of
// newKeyReader on a terminal, else in as it is, which no cancel stops. It
// also returns what finishes its ownership. A read that a cancel could not
// stop, or whose cancel reported success without ending it, stays open and
// is registered until it actually ends.
func inputOf(in io.Reader) (keys.CancelReader, func(), error) {
	if f, ok := in.(*os.File); ok && isTerminal(f) {
		if err := keyread.CheckStuck(f); err != nil {
			return nil, nil, terminalReadError(err)
		}
		cr, err := newKeyReader(f)
		if err != nil {
			return nil, nil, terminalReadError(err)
		}
		s := &stoppable{cr: cr}
		return s, func() { s.finish(f) }, nil
	}
	return plainInput{in}, func() {}, nil
}

// stoppable is a terminal's reader that tracks in-flight reads and registers
// HoldStuck when a read cannot be cancelled, so it is never closed under an
// active read and no later reader starts on the same terminal.
type stoppable struct {
	cr         cancelreader.CancelReader
	mu         sync.Mutex
	reading    bool
	stopping   bool
	readDone   chan struct{}
	cancelOnce sync.Once
	cancelOK   bool
	finishOnce sync.Once
	closeOnce  sync.Once
}

func (s *stoppable) Read(p []byte) (int, error) {
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return 0, cancelreader.ErrCanceled
	}
	done := make(chan struct{})
	s.reading, s.readDone = true, done
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.reading = false
		close(done)
		s.mu.Unlock()
	}()
	return s.cr.Read(p) //nolint:wrapcheck // a reader passes its reader's errors on as they are
}

func (s *stoppable) Cancel() bool {
	s.cancelOnce.Do(func() {
		s.mu.Lock()
		s.stopping = true
		s.mu.Unlock()
		s.cancelOK = s.cr.Cancel()
	})
	return s.cancelOK
}

func (s *stoppable) finish(f *os.File) {
	s.finishOnce.Do(func() {
		cancelled := s.Cancel()
		s.mu.Lock()
		reading, done := s.reading, s.readDone
		s.mu.Unlock()
		if !reading {
			_ = s.close()
			return
		}
		cause := keyread.ErrCannotCancel
		if cancelled {
			cause = keyread.ErrReadGoesOn
		}
		keyread.HoldStuck(f, s.close, done, cause)
	})
}

func (s *stoppable) close() error {
	s.closeOnce.Do(func() { _ = s.cr.Close() })
	return nil
}

// plainInput is a reader that no cancel stops.
type plainInput struct{ io.Reader }

func (plainInput) Cancel() bool { return false }

// oneByte reads at most one byte at a time.
type oneByte struct{ keys.CancelReader }

func (o oneByte) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return o.CancelReader.Read(p) //nolint:wrapcheck // a reader passes its reader's errors on as they are
}
