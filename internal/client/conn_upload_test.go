package client

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
)

type deadlineCountWriter struct {
	w           *io.PipeWriter
	deadlines   atomic.Int32
	closeCounts atomic.Int32
}

func (d *deadlineCountWriter) Write(p []byte) (int, error) { return d.w.Write(p) }
func (d *deadlineCountWriter) SetWriteDeadline(time.Time) error {
	d.deadlines.Add(1)
	return nil
}
func (d *deadlineCountWriter) Close() error {
	d.closeCounts.Add(1)
	return d.w.Close()
}

func TestConnUploadCancelsStalledWriteAndReleasesTurn(t *testing.T) {
	t.Parallel()
	inR, inW := io.Pipe()
	defer inR.Close()
	dw := &deadlineCountWriter{w: inW}
	c := &Conn{
		stdin:   dw,
		w:       proto.NewWriter(dw),
		pending: map[uint64]chan proto.Response{},
		done:    make(chan struct{}),
	}

	ctx1, cancel1 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel1()
	start := time.Now()
	_, err1 := c.Upload(ctx1, "abcd2345", "file.png", []byte("payload"))
	if !errors.Is(err1, context.DeadlineExceeded) {
		t.Fatalf("Upload err = %v, want context.DeadlineExceeded", err1)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("stalled Upload hung for %v", time.Since(start))
	}
	if dw.deadlines.Load() != 1 || dw.closeCounts.Load() != 1 {
		t.Fatalf("closeStdin deadlines=%d closes=%d, want 1 each", dw.deadlines.Load(), dw.closeCounts.Load())
	}

	// Upload turn must be released and second upload observes the closed connection immediately.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	_, err2 := c.Upload(ctx2, "abcd2345", "file2.png", []byte("payload2"))
	if !errors.Is(err2, ErrClosed) {
		t.Fatalf("second Upload err = %v, want ErrClosed", err2)
	}
	// Additional abortWrite / Close must never double-close stdin.
	c.abortWrite()
	c.Close()
	if dw.closeCounts.Load() != 1 {
		t.Fatalf("stdin closed %d times, want 1", dw.closeCounts.Load())
	}
}
