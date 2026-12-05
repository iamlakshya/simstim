//go:build unix

package client

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReadConfigFileRejectsFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo.toml")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	var re *ConfigReadError
	_, exists, err := ReadConfigFile(fifo)
	if !exists || !errors.As(err, &re) || re.Code != "unreadable" || !re.NonRegular {
		t.Fatalf("fifo = (exists=%v, err=%v), want unreadable non-regular", exists, err)
	}
}
