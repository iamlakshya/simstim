//go:build linux

package host

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReadRootOwnedFileRejectsSymlinkAndFIFO(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "target")
	if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, ok := readRootOwnedFile(link); ok {
		t.Fatal("readRootOwnedFile accepted a symlink")
	}

	fifo := filepath.Join(tmp, "pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, ok := readRootOwnedFile(fifo); ok {
		t.Fatal("readRootOwnedFile accepted a FIFO")
	}
}
