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
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/keyread"
	"github.com/iamlakshya/simstim/internal/pty"
)

const readRestoreTestTimeout = 15 * time.Second

type closeOnPasteOffWriter struct {
	mu        sync.Mutex
	ready     chan struct{}
	signalled bool
	closed    bool
	target    *os.File
}

func (w *closeOnPasteOffWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := string(p)
	if w.ready != nil && !w.signalled && strings.Contains(s, pasteOn) {
		w.signalled = true
		close(w.ready)
	}
	if !w.closed && strings.Contains(s, pasteOff) {
		w.closed = true
		_ = keyread.Release(w.target)
		_ = w.target.Close()
	}
	return len(p), nil
}

func (w *closeOnPasteOffWriter) rawReady() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.signalled
}

// openRestoreTestPTY creates a PTY pair for testing readTerminalLine restore
// failures. When payload is non-empty, it writes payload to ptmx only after
// readTerminalLine has switched tty to raw mode (signalled by pasteOn on echo),
// avoiding canonical-mode 4095-byte truncation and ECHO backpressure.
func openRestoreTestPTY(t *testing.T, payload string) (ctx context.Context, tty *os.File, echo *closeOnPasteOffWriter, stop func() error) {
	t.Helper()
	t.Setenv("TERM", "xterm-256color")
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatalf("pty.Open: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), readRestoreTestTimeout)
	ready := make(chan struct{})
	echo = &closeOnPasteOffWriter{ready: ready, target: tty}

	writeDone := make(chan struct{})
	var writeErr error
	if payload != "" {
		go func() {
			defer close(writeDone)
			select {
			case <-ready:
			case <-ctx.Done():
				writeErr = ctx.Err()
				return
			}
			const chunkSize = 4 << 10
			for off := 0; off < len(payload); off += chunkSize {
				if ctx.Err() != nil {
					writeErr = ctx.Err()
					return
				}
				end := min(off+chunkSize, len(payload))
				if _, werr := io.WriteString(ptmx, payload[off:end]); werr != nil {
					writeErr = werr
					return
				}
			}
		}()
	} else {
		close(writeDone)
	}

	var stopOnce sync.Once
	stop = func() error {
		stopOnce.Do(func() {
			cancel()
			_ = keyread.Release(tty)
			_ = tty.Close()
			_ = ptmx.Close()
			<-writeDone
		})
		return writeErr
	}
	t.Cleanup(func() { _ = stop() })
	return ctx, tty, echo, stop
}

func TestReadTerminalLineReturnsRestoreError(t *testing.T) {
	ctx, tty, echo, stop := openRestoreTestPTY(t, "y\r")

	line, err := readTerminalLine(ctx, tty, echo, "Proceed? ", false)
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("readTerminalLine timed out after %v (rawReady=%v, writeErr=%v)", readRestoreTestTimeout, echo.rawReady(), stop())
	}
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
	_, tty, echo, _ := openRestoreTestPTY(t, "")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	line, err := readTerminalLine(ctx, tty, echo, "Proceed? ", false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("readTerminalLine(cancelled) = (%q, %v), want context.Canceled", line, err)
	}
}

func TestReadTerminalLineJoinsNonCancelReadErrorWithRestoreError(t *testing.T) {
	// Exceed maxAnswerBytes via a fast bracketed paste plus one extra rune so
	// editLine returns answerTooLongError() (a non-cancel *client.UserError)
	// while closeOnPasteOffWriter forces doRestore() to fail on the closed fd.
	payload := "\x1b[200~" + strings.Repeat("a", maxAnswerBytes) + "\x1b[201~x"
	ctx, tty, echo, stop := openRestoreTestPTY(t, payload)

	line, err := readTerminalLine(ctx, tty, echo, "Value? ", true)
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("readTerminalLine timed out after %v (rawReady=%v, writeErr=%v)", readRestoreTestTimeout, echo.rawReady(), stop())
	}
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
