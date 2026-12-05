//go:build unix

package client

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestReadEnvFileRejectsFIFOWithoutBlocking(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "pipe.env")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReadEnvFile(fifo, nil)
		done <- err
	}()
	select {
	case err := <-done:
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "bad_env" {
			t.Fatalf("ReadEnvFile(fifo) = %v, want bad_env", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadEnvFile blocked on FIFO")
	}
}
