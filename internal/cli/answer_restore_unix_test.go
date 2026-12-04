//go:build linux || darwin

package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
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

func TestReadTerminalLineJoinsNonCancelReadErrorWithRestoreError(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatalf("pty.Open: %v", err)
	}
	defer ptmx.Close()
	defer tty.Close()

	// Exceed maxAnswerBytes via a fast bracketed paste plus one extra rune so
	// editLine returns answerTooLongError() (a non-cancel *client.UserError)
	// while closeOnPasteOffWriter forces doRestore() to fail on the closed fd.
	go func() {
		payload := "\x1b[200~" + strings.Repeat("a", maxAnswerBytes) + "\x1b[201~x"
		_, _ = io.WriteString(ptmx, payload)
	}()

	echo := &closeOnPasteOffWriter{target: tty}
	line, err := readTerminalLine(context.Background(), tty, echo, "Value? ", true)
	if line != "" {
		t.Fatalf("readTerminalLine returned line %q on overflow+restore error", line)
	}
	if !errors.Is(err, syscall.EBADF) && !errors.Is(err, os.ErrClosed) {
		t.Fatalf("readTerminalLine err = %v, want joined restore error (EBADF/ErrClosed)", err)
	}
	rep := describe(err, nil)
	if rep.code != "answer_too_long" || rep.kind != client.KindUsage {
		t.Fatalf("describe code/kind = (%q, %v), want (answer_too_long, KindUsage)", rep.code, rep.kind)
	}
	if !strings.Contains(rep.msg, "answer is longer than") || !strings.Contains(rep.msg, "could not restore the terminal from raw mode") {
		t.Fatalf("describe msg = %q, want both read and restore errors", rep.msg)
	}
	if !strings.Contains(rep.try, "stty sane") {
		t.Fatalf("describe try = %q, want raw-mode reset hint", rep.try)
	}

	// Plain I/O read error joined with a restore failure also surfaces both
	// causes and recovery guidance.
	ioErr := errors.New("read failed")
	rerr := errors.New("tcsetattr failed")
	joined := joinTerminalRestoreError(ioErr, rerr)
	if !errors.Is(joined, ioErr) || !errors.Is(joined, rerr) {
		t.Fatalf("joinTerminalRestoreError did not wrap both causes: %v", joined)
	}
	rep = describe(joined, nil)
	if rep.code != "terminal_restore_failed" || !strings.Contains(rep.msg, "read failed") || !strings.Contains(rep.msg, "tcsetattr failed") || !strings.Contains(rep.try, "stty sane") {
		t.Fatalf("describe(joined) = %+v, want both causes and reset hint", rep)
	}
}
