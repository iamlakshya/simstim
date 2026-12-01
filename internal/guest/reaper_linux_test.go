//go:build linux

package guest

import (
	"os"
	"syscall"
	"testing"
	"time"
)

func TestStartReaperLoopWaitsForGoroutineExit(t *testing.T) {
	ch := make(chan os.Signal, 1)
	reapStarted := make(chan struct{})
	reapRelease := make(chan struct{})
	sigStopped := false

	stop := startReaperLoop(ch, func() { sigStopped = true }, func() {
		close(reapStarted)
		<-reapRelease
	})

	ch <- syscall.SIGCHLD
	select {
	case <-reapStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("reap callback was not invoked")
	}

	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		stop()
	}()

	select {
	case <-stopDone:
		t.Fatal("stop returned while reaper goroutine was still inside reap callback")
	case <-time.After(50 * time.Millisecond):
	}

	close(reapRelease)
	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("stop did not return after reap callback finished")
	}
	if !sigStopped {
		t.Fatal("expected signal stop callback to run")
	}
	// Idempotent second stop must not panic or block.
	stop()
}
