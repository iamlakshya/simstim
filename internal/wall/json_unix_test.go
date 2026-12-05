//go:build unix

package wall

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestReadJSONRejectsFIFO(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	var dst map[string]string
	err := ReadJSON(dir, "pipe.json", &dst)
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("ReadJSON(FIFO) = %v, want non-regular error", err)
	}
}
