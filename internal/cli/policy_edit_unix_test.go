//go:build unix

package cli

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestFindTOMLSectionLineRejectsFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "config.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := findTOMLSectionLine(fifo, "[network]")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "config_unreadable" {
		t.Fatalf("findTOMLSectionLine(FIFO) = %v, want config_unreadable UserError", err)
	}
}
