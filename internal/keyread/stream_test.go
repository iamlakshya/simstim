package keyread

import (
	"errors"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/muesli/cancelreader"
)

type stubStreamReader struct {
	mu             sync.Mutex
	cancels        bool
	cancelUnblocks bool
	reads          int
	closes         int
	entered        chan struct{}
	unblock        chan struct{}
	chunks         chan []byte
	endErr         error
}

func newStubStreamReader(cancels bool) *stubStreamReader {
	return &stubStreamReader{
		cancels: cancels,
		entered: make(chan struct{}, 4),
		unblock: make(chan struct{}),
		chunks:  make(chan []byte, 4),
		endErr:  io.EOF,
	}
}

func (r *stubStreamReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	r.reads++
	r.mu.Unlock()
	r.entered <- struct{}{}
	select {
	case b := <-r.chunks:
		return copy(p, b), nil
	case <-r.unblock:
		return 0, r.endErr
	}
}

func (r *stubStreamReader) Cancel() bool {
	if r.cancels && r.cancelUnblocks {
		select {
		case <-r.unblock:
		default:
			close(r.unblock)
		}
	}
	return r.cancels
}

func (r *stubStreamReader) Close() error {
	r.mu.Lock()
	r.closes++
	r.mu.Unlock()
	return nil
}

func TestStreamParkedAndOnDemand(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "tty")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	sr := newStubStreamReader(false)
	var seenBytes int
	s, err := StartStream(f, StreamOptions{
		Open:    func(io.Reader) (cancelreader.CancelReader, error) { return sr, nil },
		BufSize: 64,
		OnRead:  func(n int) { seenBytes += n },
	})
	if err != nil {
		t.Fatalf("StartStream: %v", err)
	}
	// Parked until Ask is called.
	select {
	case <-sr.entered:
		t.Fatal("Read started before Ask")
	default:
	}

	sr.chunks <- []byte("ab")
	s.Ask()
	if got := string(<-s.Ch()); got != "ab" || seenBytes != 2 {
		t.Fatalf("chunk=%q seenBytes=%d, want ab/2", got, seenBytes)
	}
	// Finish when parked closes reader without cancelling.
	if s.Finish() {
		t.Fatal("Finish reported stuck when parked")
	}
	<-s.Done()
	sr.mu.Lock()
	reads, closes := sr.reads, sr.closes
	sr.mu.Unlock()
	if reads != 1 || closes != 1 {
		t.Fatalf("reads=%d closes=%d, want 1/1", reads, closes)
	}
}

func TestStreamHoldsStuckReader(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cancels bool
		want    error
	}{
		{"uncancellable", false, ErrCannotCancel},
		{"cancel_timeout", true, ErrReadGoesOn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.CreateTemp(t.TempDir(), "tty")
			if err != nil {
				t.Fatal(err)
			}
			sr := newStubStreamReader(tc.cancels)
			timeout := make(chan time.Time)
			if tc.cancels {
				close(timeout)
			}
			s, err := StartStream(f, StreamOptions{
				Open:        func(io.Reader) (cancelreader.CancelReader, error) { return sr, nil },
				ReleaseWait: time.Millisecond,
				After:       func(time.Duration) <-chan time.Time { return timeout },
			})
			if err != nil {
				t.Fatalf("StartStream: %v", err)
			}
			s.Ask()
			<-sr.entered
			if !s.Finish() {
				t.Fatal("Finish = false, want stuck = true")
			}
			// A second Finish while the read is still stuck must keep reporting stuck = true.
			if !s.Finish() {
				t.Fatal("second Finish while still stuck = false, want true")
			}
			if err := CheckStuck(f); !errors.Is(err, ErrStuck) || !errors.Is(err, tc.want) {
				t.Fatalf("CheckStuck = %v, want %v", err, tc.want)
			}
			sr.mu.Lock()
			closesBefore := sr.closes
			sr.mu.Unlock()
			if closesBefore != 0 {
				t.Fatalf("closed reader while Read was blocked")
			}
			close(sr.unblock)
			<-s.Done()
			if s.Finish() {
				t.Fatal("Finish after stuck read exited = true, want false")
			}
			if err := CheckStuck(f); err != nil {
				t.Fatalf("CheckStuck after unblock = %v", err)
			}
			sr.mu.Lock()
			closesAfter := sr.closes
			sr.mu.Unlock()
			if closesAfter != 1 {
				t.Fatalf("closes after unblock = %d, want 1", closesAfter)
			}
			_ = f.Close()
		})
	}

	t.Run("concurrent_finish_joins_in_flight_finish", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "tty")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		sr := newStubStreamReader(true)
		afterCalled := make(chan struct{})
		timeout := make(chan time.Time)
		s, err := StartStream(f, StreamOptions{
			Open:        func(io.Reader) (cancelreader.CancelReader, error) { return sr, nil },
			ReleaseWait: time.Millisecond,
			After: func(time.Duration) <-chan time.Time {
				close(afterCalled)
				return timeout
			},
		})
		if err != nil {
			t.Fatalf("StartStream: %v", err)
		}
		s.Ask()
		<-sr.entered

		firstRes := make(chan bool, 1)
		go func() { firstRes <- s.Finish() }()
		<-afterCalled

		secondStarted := make(chan struct{})
		secondRes := make(chan bool, 1)
		go func() {
			close(secondStarted)
			secondRes <- s.Finish()
		}()
		<-secondStarted
		for range 8 {
			runtime.Gosched()
		}
		select {
		case got := <-secondRes:
			t.Fatalf("concurrent second Finish returned %v before first Finish completed", got)
		default:
		}

		close(timeout)
		if !<-firstRes {
			t.Fatal("first Finish = false, want stuck = true")
		}
		if !<-secondRes {
			t.Fatal("concurrent second Finish = false, want stuck = true")
		}
		close(sr.unblock)
		<-s.Done()
		if err := CheckStuck(f); err != nil {
			t.Fatalf("CheckStuck after unblock = %v", err)
		}
	})
}

func TestStreamErrReporting(t *testing.T) {
	simEIO := errors.New("simulated EIO")
	for _, tc := range []struct {
		name    string
		readErr error
		wantErr error
	}{
		{name: "unexpected error", readErr: simEIO, wantErr: simEIO},
		{name: "EOF", readErr: io.EOF},
		{name: "canceled", readErr: cancelreader.ErrCanceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.CreateTemp(t.TempDir(), "tty")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()

			sr := newStubStreamReader(false)
			sr.endErr = tc.readErr
			close(sr.unblock)
			s, err := StartStream(f, StreamOptions{
				Open: func(io.Reader) (cancelreader.CancelReader, error) { return sr, nil },
			})
			if err != nil {
				t.Fatalf("StartStream: %v", err)
			}
			defer s.Finish()

			s.Ask()
			if b, ok := <-s.Ch(); ok {
				t.Fatalf("expected closed channel, got %q", b)
			}
			got := s.Err()
			if tc.wantErr != nil {
				if !errors.Is(got, tc.wantErr) || !strings.HasPrefix(got.Error(), "read the terminal: ") {
					t.Fatalf("Err() = %v, want read the terminal wrapping %v", got, tc.wantErr)
				}
			} else if got != nil {
				t.Fatalf("Err() = %v, want nil", got)
			}
		})
	}

	t.Run("error during Finish is ignored", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "tty")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()

		sr := newStubStreamReader(true)
		sr.cancelUnblocks = true
		sr.endErr = simEIO
		s, err := StartStream(f, StreamOptions{
			Open: func(io.Reader) (cancelreader.CancelReader, error) { return sr, nil },
		})
		if err != nil {
			t.Fatalf("StartStream: %v", err)
		}
		s.Ask()
		<-sr.entered
		if s.Finish() {
			t.Fatal("Finish reported stuck")
		}
		<-s.Done()
		if got := s.Err(); got != nil {
			t.Fatalf("Err() during Finish = %v, want nil", got)
		}
	})
}
