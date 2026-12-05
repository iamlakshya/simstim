//go:build unix

package sigstore_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/supply/sigstore"
)

func TestLoadTrustedRootRejectsFIFOWithoutHanging(t *testing.T) {
	fifoPath := filepath.Join(t.TempDir(), "trusted_root.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, _, err := sigstore.LoadTrustedRoot(fifoPath)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("LoadTrustedRoot(FIFO) = %v, want regular-file error", err)
		}
	case <-time.After(500 * time.Millisecond):
		if w, err := os.OpenFile(fifoPath, os.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
			_ = w.Close()
		}
		<-done
		t.Fatal("LoadTrustedRoot hung opening FIFO without O_NONBLOCK")
	}
}
