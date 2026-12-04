//go:build linux || darwin

package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/pty"
)

type closeOnPasteOffWriter struct {
	mu     sync.Mutex
	closed bool
	target *os.File
}

func (w *closeOnPasteOffWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.closed && strings.Contains(string(p), pasteOff) {
		w.closed = true
		_ = w.target.Close()
	}
	return len(p), nil
}

func TestReadTerminalLineReturnsRestoreError(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatalf("pty.Open: %v", err)
	}
	defer ptmx.Close()
	defer tty.Close()

	go func() {
		_, _ = io.WriteString(ptmx, "y\r")
	}()

	echo := &closeOnPasteOffWriter{target: tty}
	line, err := readTerminalLine(context.Background(), tty, echo, "Proceed? ", false)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "terminal_restore_failed" {
		t.Fatalf("readTerminalLine = (%q, %v), want UserError code terminal_restore_failed", line, err)
	}
	if line != "" {
		t.Fatalf("readTerminalLine returned accepted line %q alongside restore error", line)
	}
	if ue.Hint == "" {
		t.Fatal("terminal_restore_failed missing Try: hint")
	}
}

func TestReadTerminalLineCancellationTakesPrecedenceOverRestoreError(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatalf("pty.Open: %v", err)
	}
	defer ptmx.Close()
	defer tty.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	echo := &closeOnPasteOffWriter{target: tty}
	line, err := readTerminalLine(ctx, tty, echo, "Proceed? ", false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("readTerminalLine(cancelled) = (%q, %v), want context.Canceled", line, err)
	}
}
