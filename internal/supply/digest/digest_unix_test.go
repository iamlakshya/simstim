//go:build unix

package digest

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestFileSHA256RejectsFIFOAndDeviceNodesWithoutBlocking(t *testing.T) {
	t.Parallel()

	fifo := filepath.Join(t.TempDir(), "pipe.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	if _, _, err := FileSHA256(fifo); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("FileSHA256(fifo) = %v, want non-regular error", err)
	}

	for _, dev := range []string{"/dev/null", "/dev/zero"} {
		if _, _, err := FileSHA256(dev); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("FileSHA256(%s) = %v, want non-regular error", dev, err)
		}
	}
}
