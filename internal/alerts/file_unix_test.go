//go:build unix

package alerts

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestReadTokenRejectsMode0600FIFOWithoutBlocking(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "token.fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readToken(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		var ae *Error
		if !errors.As(err, &ae) || !strings.Contains(ae.Msg, "regular file") {
			t.Fatalf("readToken(fifo) = %v, want *Error rejecting non-regular file", err)
		}
	case <-time.After(500 * time.Millisecond):
		// Unblock any hung reader so the test goroutine can exit.
		if w, err := os.OpenFile(fifo, os.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
			_ = w.Close()
		}
		t.Fatal("readToken hung on mode-0600 FIFO")
	}
}
