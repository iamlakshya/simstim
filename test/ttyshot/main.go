// Command ttyshot runs a program in a pseudo-terminal, feeds it keys from a
// script, and prints the rendered screen at checkpoints. It lets tests see a
// TUI the way a person would, not as a raw byte stream.
//
// Script lines:
//
//	send "text with \r and \x1b escapes"   (a Go-quoted string)
//	type "text" [delay]                    (type one rune at a time)
//	wait "regex" [timeout]                 (wait until the screen matches)
//	sleep 500ms
//	shot                                   (print the screen)
//	expect "regex"                         (fail unless the screen matches)
//	record start                           (start recording frames and output)
//	record save out.svg [out.cast] [hold]  (save recording)
//	save path                              (write the screen with colours: SVG if path ends in .svg, else ANSI)
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/charmbracelet/x/vt"

	"github.com/iamlakshya/simstim/internal/pty"
)

const (
	ttyshotUsageHint  = "go run ./test/ttyshot [-cols n] [-rows n] [-script f] -- command [args…]"
	ttyshotScriptHint = "Check the script syntax (send, type, wait, expect, sleep, shot, record, save)."
)

// exitError ends ttyshot with code: 2 for a bad script or usage, 1 for a failure.
type exitError struct {
	code int
	msg  string
	hint string
}

func (e *exitError) Error() string { return e.msg }

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ttyshot", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cols := fs.Int("cols", 110, "columns")
	rows := fs.Int("rows", 32, "rows")
	script := fs.String("script", "", "script file (default: stdin)")
	if err := fs.Parse(args); err != nil {
		writeError(stderr, err.Error(), ttyshotUsageHint)
		return 2
	}
	if fs.NArg() == 0 {
		writeError(stderr, "ttyshot needs a command to run", ttyshotUsageHint)
		return 2
	}
	if *cols < 1 || *cols > 1000 || *rows < 1 || *rows > 1000 {
		writeError(stderr, "-cols and -rows must be between 1 and 1000", ttyshotUsageHint)
		return 2
	}
	in := stdin
	if *script != "" {
		f, err := os.Open(*script)
		if err != nil {
			writeError(stderr, fmt.Sprintf("open script %s: %v", *script, err), "Check the -script path and permissions.")
			return 2
		}
		defer f.Close()
		in = f
	}
	cmd := exec.CommandContext(context.Background(), fs.Arg(0), fs.Args()[1:]...)
	cmd.Env = os.Environ()
	t, err := start(cmd, *cols, *rows)
	if err != nil {
		writeError(stderr, err.Error(), "Check that the command exists and is executable.")
		return 1
	}
	t.out = stdout
	t.errOut = stderr
	defer t.close()

	err = t.run(in)
	var ee *exitError
	switch {
	case errors.As(err, &ee):
		hint := ee.hint
		if hint == "" {
			hint = ttyshotScriptHint
		}
		writeError(stderr, ee.msg, hint)
		return ee.code
	case err != nil:
		writeError(stderr, err.Error(), "Check that the command stayed running and any output paths are writable.")
		return 1
	case t.failed:
		return 1
	default:
		return 0
	}
}

func writeError(w io.Writer, msg, hint string) {
	fmt.Fprintf(w, "Error: %s\n\nTry: %s\n", msg, hint)
}

// term is the program under test: its pseudo-terminal, the emulator that
// draws its screen, its background I/O goroutines, and an animation being
// recorded.
type term struct {
	cmd        *exec.Cmd
	ptmx       *os.File
	emu        *vt.SafeEmulator
	out        io.Writer
	errOut     io.Writer
	mu         sync.Mutex
	recMu      sync.Mutex
	rec        *recording
	pumpDone   chan struct{}
	replyDone  chan struct{}
	closeOnce  sync.Once
	cols, rows int
	failed     bool
}

// start runs cmd in a pseudo-terminal of the given size, and draws its output.
// Callers must call t.close() to stop recordings, release terminal resources,
// join background goroutines and reap cmd.
func start(cmd *exec.Cmd, cols, rows int) (*term, error) {
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)}) //nolint:gosec // G115: runCLI checks both are at most 1000
	if err != nil {
		return nil, fmt.Errorf("start %s: %w", cmd.Path, err)
	}
	t := &term{
		cmd:       cmd,
		ptmx:      ptmx,
		emu:       vt.NewSafeEmulator(cols, rows),
		out:       os.Stdout,
		errOut:    os.Stderr,
		pumpDone:  make(chan struct{}),
		replyDone: make(chan struct{}),
		cols:      cols,
		rows:      rows,
	}
	// Replies to the program's queries go back to it, like a real terminal.
	// Keep draining t.emu until t.emu.Close() signals EOF so a write error
	// during shutdown never strands t.emu.Write on its internal io.Pipe.
	go func() {
		defer close(t.replyDone)
		buf := make([]byte, 4096)
		for {
			n, rerr := t.emu.Read(buf)
			if n > 0 {
				_, _ = ptmx.Write(buf[:n])
			}
			if rerr != nil {
				return
			}
		}
	}()
	go t.pump()
	return t, nil
}

// close signals any active recording to stop, kills the child process and
// unblocks PTY I/O before joining pump, reply and recording goroutines, then
// closes the emulator and reaps the child.
func (t *term) close() {
	t.closeOnce.Do(func() {
		t.recMu.Lock()
		r := t.rec
		t.rec = nil
		t.recMu.Unlock()
		if r != nil {
			// Signal the sampler first, but join it only after PTY I/O and
			// pump() have unblocked so a stalled reply write holding t.mu
			// cannot deadlock close().
			r.signalStop()
		}
		if t.cmd != nil && t.cmd.Process != nil {
			_ = t.cmd.Process.Kill()
		}
		if t.ptmx != nil {
			_ = t.ptmx.Close()
		}
		if t.pumpDone != nil {
			<-t.pumpDone
		}
		if t.emu != nil {
			// Unblock the reply goroutine via the thread-safe pipe writer before
			// calling t.emu.Close(), which mutates vt.Emulator's unguarded closed flag.
			if c, ok := t.emu.InputPipe().(io.Closer); ok {
				_ = c.Close()
			}
		}
		if t.replyDone != nil {
			<-t.replyDone
		}
		if r != nil {
			r.wait()
		}
		if t.emu != nil {
			t.mu.Lock()
			_ = t.emu.Close()
			t.mu.Unlock()
		}
		if t.cmd != nil {
			_ = t.cmd.Wait()
		}
	})
}

// pump feeds the program's output to the emulator, and to a recording.
func (t *term) pump() {
	defer close(t.pumpDone)
	buf := make([]byte, 64<<10)
	for {
		n, err := t.ptmx.Read(buf)
		if n > 0 {
			t.mu.Lock()
			_, _ = t.emu.Write(buf[:n])
			t.mu.Unlock()
			t.recMu.Lock()
			if t.rec != nil {
				t.rec.output(buf[:n])
			}
			t.recMu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

// screen is the screen's text, one line a row, without trailing spaces.
func (t *term) screen() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var b strings.Builder
	for y := range t.emu.Height() {
		var line strings.Builder
		for x := range t.emu.Width() {
			if c := t.emu.CellAt(x, y); c != nil && c.Content != "" {
				line.WriteString(c.Content)
			} else if c == nil || c.Width != 0 {
				line.WriteByte(' ')
			}
		}
		b.WriteString(strings.TrimRight(line.String(), " ") + "\n")
	}
	return b.String()
}

// save writes the screen with its colours and styles: an SVG image for a
// path ending in .svg, otherwise ANSI text.
func (t *term) save(path string) error {
	t.mu.Lock()
	styled := t.emu.Render()
	if strings.HasSuffix(path, ".svg") {
		styled = svgScreen(t.emu)
	}
	t.mu.Unlock()
	if err := os.WriteFile(path, []byte(styled), 0o644); err != nil {
		return fmt.Errorf("save the screen: %w", err)
	}
	return nil
}

func (t *term) stdout() io.Writer {
	if t.out != nil {
		return t.out
	}
	return os.Stdout
}

func (t *term) stderr() io.Writer {
	if t.errOut != nil {
		return t.errOut
	}
	return os.Stderr
}
