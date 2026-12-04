package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"
)

var errInputReadTimedOut = errors.New("input read timed out")

type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

type closeWithErrorer interface {
	CloseWithError(error) error
}

// inputDeadlineReader enforces a per-read idle deadline on stdin so a stalled
// request line, payload or trailing EOF read cannot hold the root launcher and
// its staging files open indefinitely.
type inputDeadlineReader struct {
	r       io.Reader
	timeout time.Duration
	noSetDL bool
}

func newInputDeadlineReader(r io.Reader, timeout time.Duration) io.Reader {
	if timeout <= 0 {
		return r
	}
	return &inputDeadlineReader{r: r, timeout: timeout}
}

func (d *inputDeadlineReader) Read(p []byte) (int, error) {
	if rd, ok := d.r.(readDeadliner); ok && !d.noSetDL {
		if err := rd.SetReadDeadline(time.Now().Add(d.timeout)); err != nil {
			if errors.Is(err, os.ErrNoDeadline) {
				d.noSetDL = true
			} else {
				return 0, fmt.Errorf("set input read deadline: %w", err)
			}
		} else {
			return readWithDeadlineError(d.r, p)
		}
	}

	if f, ok := d.r.(*os.File); ok {
		if supported, err := waitFileReadable(f, d.timeout); supported {
			if err != nil {
				return 0, err
			}
			return readPlainInput(f, p)
		}
	}

	var timedOut atomic.Bool
	var timer *time.Timer
	switch c := d.r.(type) {
	case closeWithErrorer:
		timer = time.AfterFunc(d.timeout, func() {
			timedOut.Store(true)
			_ = c.CloseWithError(errInputReadTimedOut)
		})
	case io.Closer:
		timer = time.AfterFunc(d.timeout, func() {
			timedOut.Store(true)
			_ = c.Close()
		})
	}
	n, err := d.r.Read(p)
	if timer != nil {
		timer.Stop()
	}
	if err == nil {
		return n, nil
	}
	if errors.Is(err, io.EOF) {
		return n, io.EOF
	}
	if timedOut.Load() {
		return n, errInputReadTimedOut
	}
	return n, fmt.Errorf("read input: %w", err)
}

func readWithDeadlineError(r io.Reader, p []byte) (int, error) {
	n, err := r.Read(p)
	if err == nil {
		return n, nil
	}
	if errors.Is(err, io.EOF) {
		return n, io.EOF
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return n, errInputReadTimedOut
	}
	return n, fmt.Errorf("read input: %w", err)
}

func readPlainInput(r io.Reader, p []byte) (int, error) {
	n, err := r.Read(p)
	if err == nil {
		return n, nil
	}
	if errors.Is(err, io.EOF) {
		return n, io.EOF
	}
	return n, fmt.Errorf("read input: %w", err)
}
