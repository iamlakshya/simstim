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
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/x/vt"

	"github.com/iamlakshya/simstim/internal/pty"
)

const (
	ttyshotUsageHint  = "go run ./test/ttyshot [-cols n] [-rows n] [-script f] -- command [args…]"
	ttyshotScriptHint = "Check the script syntax (send, type, wait, expect, sleep, shot, record, save)."
)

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

// close stops any active recording, kills and reaps the child process, closes
// the PTY and emulator, and waits for both background goroutines to exit.
func (t *term) close() {
	t.closeOnce.Do(func() {
		t.recMu.Lock()
		r := t.rec
		t.rec = nil
		t.recMu.Unlock()
		if r != nil {
			r.stopAndWait()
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

// run follows the script, one line at a time.
func (t *term) run(in io.Reader) error {
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		verb, rest, _ := strings.Cut(line, " ")
		if err := t.do(verb, rest); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read the script: %w", err)
	}
	return nil
}

func (t *term) do(verb, rest string) error {
	switch verb {
	case "send":
		s, tail, err := parseQuotedAndTail(rest)
		if err != nil || tail != "" {
			return &exitError{code: 2, msg: fmt.Sprintf("bad send %q", rest), hint: `Use a Go-quoted string, for example: send "hello\r".`}
		}
		if _, err := t.ptmx.Write([]byte(s)); err != nil {
			return fmt.Errorf("send: write to terminal: %w", err)
		}
	case "type":
		return t.typeText(rest)
	case "sleep":
		arg := strings.TrimSpace(rest)
		d, err := time.ParseDuration(arg)
		if err != nil || d < 0 {
			return &exitError{code: 2, msg: fmt.Sprintf("bad sleep duration %q", rest), hint: "Pass a non-negative Go duration, for example: sleep 500ms."}
		}
		time.Sleep(d)
	case "wait", "expect":
		return t.wait(verb, rest)
	case "shot":
		if strings.TrimSpace(rest) != "" {
			return &exitError{code: 2, msg: fmt.Sprintf("unexpected arguments for shot: %q", rest), hint: "Write shot on its own line with no arguments."}
		}
		fmt.Fprint(t.stdout(), "----\n"+t.screen()+"----\n")
	case "record":
		return t.record(rest)
	case "save":
		path := strings.TrimSpace(rest)
		if path == "" {
			return &exitError{code: 2, msg: "save requires an output path", hint: "Pass a file path, for example: save out.svg."}
		}
		return t.save(path)
	default:
		return &exitError{code: 2, msg: fmt.Sprintf("unknown script command %q", verb), hint: ttyshotScriptHint}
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

// parseQuotedAndTail extracts a leading Go-quoted string from rest using
// strconv.QuotedPrefix and returns the unquoted string plus any trimmed
// trailing argument separated by whitespace.
func parseQuotedAndTail(rest string) (string, string, error) {
	s := strings.TrimSpace(rest)
	prefix, err := strconv.QuotedPrefix(s)
	if err != nil {
		return "", "", fmt.Errorf("quoted string: %w", err)
	}
	text, err := strconv.Unquote(prefix)
	if err != nil {
		return "", "", fmt.Errorf("unquote string: %w", err)
	}
	tail := s[len(prefix):]
	if tail != "" && tail[0] != ' ' && tail[0] != '\t' {
		return "", "", fmt.Errorf("unexpected trailing text %q after quoted string", tail)
	}
	return text, strings.TrimSpace(tail), nil
}

// typeText types "text" [delay] one key at a time, as a person types.
func (t *term) typeText(rest string) error {
	text, tail, err := parseQuotedAndTail(rest)
	if err != nil {
		return &exitError{code: 2, msg: fmt.Sprintf("bad type %q: %v", rest, err), hint: `Pass a Go-quoted string and optional delay, for example: type "hello" 70ms.`}
	}
	delay := 70 * time.Millisecond
	if tail != "" {
		d, perr := time.ParseDuration(tail)
		if perr != nil || d < 0 {
			return &exitError{code: 2, msg: fmt.Sprintf("bad type delay %q", tail), hint: `Pass a non-negative Go duration, for example: type "hello" 70ms.`}
		}
		delay = d
	}
	for _, r := range text {
		if _, err := t.ptmx.Write([]byte(string(r))); err != nil {
			return fmt.Errorf("type: write to terminal: %w", err)
		}
		time.Sleep(delay)
	}
	return nil
}

// wait waits until the screen matches "regex" [timeout]; expect checks once.
func (t *term) wait(verb, rest string) error {
	pat, tail, err := parseQuotedAndTail(rest)
	if err != nil {
		return &exitError{code: 2, msg: fmt.Sprintf("bad pattern %q", rest), hint: `Pass a Go-quoted regular expression, for example: wait "ready" 5s.`}
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return &exitError{code: 2, msg: fmt.Sprintf("bad pattern %q: %v", pat, err), hint: "Fix the regular expression syntax and try again."}
	}
	timeout := 10 * time.Second
	if verb == "expect" {
		timeout = 0
	}
	if tail != "" {
		d, perr := time.ParseDuration(tail)
		if perr != nil || d < 0 {
			return &exitError{code: 2, msg: fmt.Sprintf("bad %s timeout %q", verb, tail), hint: fmt.Sprintf(`Pass a non-negative Go duration, for example: %s "ready" 5s.`, verb)}
		}
		timeout = d
	}
	deadline := time.Now().Add(timeout)
	for !re.MatchString(t.screen()) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	switch {
	case !re.MatchString(t.screen()):
		fmt.Fprintf(t.stdout(), "FAIL %s %q\n%s", verb, pat, t.screen())
		t.failed = true
	case verb == "expect":
		fmt.Fprintf(t.stdout(), "PASS %q\n", pat)
	}
	return nil
}

// record handles record start, and record save <picture.svg> [<cast>] [hold].
func (t *term) record(rest string) error {
	args := strings.Fields(rest)
	if len(args) == 0 {
		return &exitError{code: 2, msg: fmt.Sprintf("bad record %q", rest), hint: "Use record start or record save <out.svg> [out.cast] [hold]."}
	}
	switch args[0] {
	case "start":
		if len(args) != 1 {
			return &exitError{code: 2, msg: fmt.Sprintf("bad record %q", rest), hint: "Write record start with no extra arguments."}
		}
		t.recMu.Lock()
		prev := t.rec
		t.rec = nil
		t.recMu.Unlock()
		if prev != nil {
			prev.stopAndWait()
		}
		next := startRecording(t.emu, &t.mu)
		t.recMu.Lock()
		t.rec = next
		t.recMu.Unlock()
		return nil
	case "save":
		if len(args) < 2 || len(args) > 4 {
			return &exitError{code: 2, msg: fmt.Sprintf("bad record %q", rest), hint: "Use record save <out.svg> [out.cast] [hold]."}
		}
		cast, hold, err := parseRecordSaveArgs(args[2:])
		if err != nil {
			return &exitError{code: 2, msg: fmt.Sprintf("bad record %q: %v", rest, err), hint: "Use record save <out.svg> [out.cast] [hold] with a non-negative hold duration."}
		}
		t.recMu.Lock()
		r := t.rec
		t.rec = nil
		t.recMu.Unlock()
		if r == nil {
			return &exitError{code: 2, msg: "record save without an active recording", hint: "Call record start before record save."}
		}
		truncated, err := r.save(args[1], cast, t.cols, t.rows, hold)
		if err != nil {
			return err
		}
		if truncated && cast != "" {
			fmt.Fprintf(t.stderr(), "ttyshot: recording output exceeded %d MiB; cast %s was truncated\n", maxCastBytes>>20, cast)
		}
		return nil
	default:
		return &exitError{code: 2, msg: fmt.Sprintf("bad record %q", rest), hint: "Use record start or record save <out.svg> [out.cast] [hold]."}
	}
}

func parseRecordSaveArgs(extra []string) (cast string, hold time.Duration, err error) {
	hold = 2 * time.Second
	seenHold := false
	for _, a := range extra {
		if d, derr := time.ParseDuration(a); derr == nil {
			if seenHold {
				return "", 0, fmt.Errorf("duplicate hold duration %q", a)
			}
			if d < 0 {
				return "", 0, fmt.Errorf("negative hold duration %q", a)
			}
			hold = d
			seenHold = true
			continue
		}
		if cast != "" {
			return "", 0, fmt.Errorf("unexpected extra argument %q", a)
		}
		cast = a
	}
	return cast, hold, nil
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
