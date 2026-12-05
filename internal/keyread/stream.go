package keyread

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/muesli/cancelreader"
)

// StreamOptions configures an on-demand raw terminal reader stream.
type StreamOptions struct {
	// Open creates the CancelReader for the input file; nil uses cancelreader.NewReader.
	Open func(io.Reader) (cancelreader.CancelReader, error)
	// Ch receives read chunks and is closed when reading ends with an error or EOF.
	// When nil, StartStream allocates an unbuffered channel.
	Ch chan []byte
	// BufSize is the read buffer size in bytes; values <= 0 default to 32 KiB.
	BufSize int
	// ReleaseWait bounds how long Finish waits for a cancelled read to exit;
	// values <= 0 use ReleaseWait.
	ReleaseWait time.Duration
	// After supplies the timeout channel for ReleaseWait; nil uses time.After.
	After func(time.Duration) <-chan time.Time
	// OnRead is called after each non-empty read with the byte count, before sending on Ch.
	OnRead func(int)
}

// Stream reads chunks from an input file on demand (one read per Ask), so
// stopping the stream when no read is in flight never needs to cancel an
// uncancellable console reader. If a read is in flight during Finish and cannot
// be stopped within ReleaseWait, Stream leaves the reader open and records it
// with HoldStuck so later readers on the same file do not race with it.
type Stream struct {
	in          *os.File
	cr          cancelreader.CancelReader
	ch          chan []byte
	wantRead    chan struct{}
	stop        chan struct{}
	readDone    chan struct{}
	releaseWait time.Duration
	after       func(time.Duration) <-chan time.Time
	onRead      func(int)

	mu         sync.Mutex
	reading    bool
	stopping   bool
	finishDone chan struct{}
	stuck      bool
	readErr    error
}

func isNormalStreamEnd(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, cancelreader.ErrCanceled)
}

// StartStream opens a CancelReader for in and parks its read goroutine until
// the caller invokes Ask. The caller can therefore enter raw mode after Open
// saves the terminal's original state.
func StartStream(in *os.File, opts StreamOptions) (*Stream, error) {
	open := opts.Open
	if open == nil {
		open = cancelreader.NewReader
	}
	cr, err := open(in)
	if err != nil {
		return nil, fmt.Errorf("read the terminal: %w", err)
	}
	ch := opts.Ch
	if ch == nil {
		ch = make(chan []byte)
	}
	bufSize := opts.BufSize
	if bufSize <= 0 {
		bufSize = 32 << 10
	}
	wait := opts.ReleaseWait
	if wait <= 0 {
		wait = ReleaseWait
	}
	after := opts.After
	if after == nil {
		after = time.After
	}
	s := &Stream{
		in:          in,
		cr:          cr,
		ch:          ch,
		wantRead:    make(chan struct{}, 1),
		stop:        make(chan struct{}),
		readDone:    make(chan struct{}),
		releaseWait: wait,
		after:       after,
		onRead:      opts.OnRead,
	}
	go s.read(bufSize)
	return s, nil
}

// Ch returns the channel receiving chunks read from the stream.
func (s *Stream) Ch() <-chan []byte { return s.ch }

// Done returns a channel closed when the reader goroutine exits.
func (s *Stream) Done() <-chan struct{} { return s.readDone }

// Err returns the unexpected terminal read error that ended the stream, if any.
// Normal ends (io.EOF, cancelreader.ErrCanceled or errors during Finish) return nil.
func (s *Stream) Err() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readErr
}

// Ask schedules one read when the stream is parked. Extra calls while a read
// is already pending or running are coalesced.
func (s *Stream) Ask() {
	if s == nil {
		return
	}
	select {
	case s.wantRead <- struct{}{}:
	default:
	}
}

// Finish stops the stream before anything else reads or closes the terminal.
// When the read cannot be stopped, the reader stays open and recorded via
// HoldStuck rather than racing with its close, and Finish reports stuck = true.
// Concurrent and subsequent calls join the first Finish and continue to report
// stuck = true until the outstanding read has ended.
func (s *Stream) Finish() (stuck bool) {
	if s == nil {
		return false
	}
	s.mu.Lock()
	if s.stopping {
		done := s.finishDone
		s.mu.Unlock()
		<-done
		select {
		case <-s.readDone:
			if s.in != nil {
				_ = CheckStuck(s.in)
			}
			return false
		default:
		}
		s.mu.Lock()
		stuck = s.stuck
		s.mu.Unlock()
		return stuck
	}
	s.stopping = true
	s.finishDone = make(chan struct{})
	reading := s.reading
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.stuck = stuck
		close(s.finishDone)
		s.mu.Unlock()
	}()
	close(s.stop)
	if !reading {
		<-s.readDone
		_ = s.cr.Close()
		return false
	}
	var cause error
	if s.cr.Cancel() {
		select {
		case <-s.readDone:
			_ = s.cr.Close()
			return false
		case <-s.after(s.releaseWait):
			cause = ErrReadGoesOn
		}
	} else {
		select {
		case <-s.readDone:
			_ = s.cr.Close()
			return false
		default:
			cause = ErrCannotCancel
		}
	}
	HoldStuck(s.in, s.cr.Close, s.readDone, cause)
	return true
}

func (s *Stream) read(bufSize int) {
	defer close(s.readDone)
	buf := make([]byte, bufSize)
	for {
		select {
		case <-s.wantRead:
		case <-s.stop:
			return
		}
		s.mu.Lock()
		if s.stopping {
			s.mu.Unlock()
			return
		}
		s.reading = true
		s.mu.Unlock()

		n, err := s.cr.Read(buf)

		s.mu.Lock()
		s.reading = false
		if err != nil && !s.stopping && !isNormalStreamEnd(err) {
			s.readErr = fmt.Errorf("read the terminal: %w", err)
		}
		s.mu.Unlock()
		if n > 0 {
			if s.onRead != nil {
				s.onRead(n)
			}
			select {
			case s.ch <- append([]byte(nil), buf[:n]...):
			case <-s.stop:
				return
			}
		}
		if err != nil {
			close(s.ch)
			return
		}
	}
}
