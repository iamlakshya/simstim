//go:build linux

package pty

import (
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

// TestOpenMatchesMasterUnderStackShrink is a regression test for the
// creack/pty@v1.1.24 unsafe.Pointer Rule 4 bug: growing a goroutine
// stack and triggering concurrent GC stack shrinks while calling Open and
// Setsize/GetsizeFull must always open the exact /dev/pts/<N> allocated for
// ptmx (never /dev/pts/0 from a stale stack pointer) and apply the requested
// window size accurately.
func TestOpenMatchesMasterUnderStackShrink(t *testing.T) {
	var stop atomic.Bool
	gcDone := make(chan struct{})
	go func() {
		defer close(gcDone)
		for !stop.Load() {
			runtime.GC()
		}
	}()
	defer func() {
		stop.Store(true)
		<-gcDone
	}()

	const iters = 1500
	for i := range iters {
		done := make(chan error, 1)
		go func(idx int) {
			_ = growStack(20)
			ptmx, tty, err := Open()
			if err != nil {
				done <- fmt.Errorf("Open: %w", err)
				return
			}
			defer ptmx.Close()
			defer tty.Close()

			var realN uint32
			if err := withFD(ptmx, func(fd int) error {
				var ierr error
				realN, ierr = unix.IoctlGetUint32(fd, unix.TIOCGPTN)
				return ierr
			}); err != nil {
				done <- fmt.Errorf("TIOCGPTN: %w", err)
				return
			}
			wantPath := fmt.Sprintf("/dev/pts/%d", realN)
			if tty.Name() != wantPath {
				done <- fmt.Errorf("opened slave %q, want %q for master ptmx", tty.Name(), wantPath)
				return
			}

			wantWS := Winsize{Rows: uint16(24 + idx%40), Cols: uint16(80 + idx%80)}
			if err := Setsize(ptmx, &wantWS); err != nil {
				done <- fmt.Errorf("Setsize: %w", err)
				return
			}
			gotWS, err := GetsizeFull(tty)
			if err != nil {
				done <- fmt.Errorf("GetsizeFull: %w", err)
				return
			}
			if *gotWS != wantWS {
				done <- fmt.Errorf("GetsizeFull = %+v, want %+v", *gotWS, wantWS)
				return
			}
			done <- nil
		}(i)
		if err := <-done; err != nil {
			t.Fatalf("iter %d: %v", i, err)
		}
	}
}
