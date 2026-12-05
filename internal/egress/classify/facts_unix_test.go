//go:build unix

package classify

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestLoadPopularityFileRejectsFIFO(t *testing.T) {
	t.Parallel()

	fifo := filepath.Join(t.TempDir(), "ranks.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	if _, err := loadPopularityFile(fifo); err == nil {
		t.Fatal("loadPopularityFile accepted FIFO, want immediate rejection")
	}
}
