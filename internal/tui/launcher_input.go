package tui

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
	uv "github.com/charmbracelet/ultraviolet"
	"github.com/muesli/cancelreader"
	"golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/keyread"
)

// launcherDeps bundles the terminal and Bubble Tea hooks for one RunWith call
// so tests can inject fakes without mutating package-level globals.
type launcherDeps struct {
	in           *os.File
	out          *os.File
	errOut       *os.File
	isTerminal   func(*os.File) bool
	getState     func(int) (*term.State, error)
	restoreState func(int, *term.State) error
	openReader   func(io.Reader) (cancelreader.CancelReader, error)
	releaseWait  time.Duration
	waitFinish   func(<-chan struct{})
	runProgram   func(context.Context, tea.Model, io.Reader, io.Writer) error
}

func (d *launcherDeps) resolve() launcherDeps {
	return d.resolveWith(nil, nil, nil)
}

func (d *launcherDeps) resolveWith(in, outFile, errOut *os.File) launcherDeps {
	var out launcherDeps
	if d != nil {
		out = *d
	}
	if out.in == nil {
		if in != nil {
			out.in = in
		} else {
			out.in = os.Stdin
		}
	}
	if out.out == nil {
		if outFile != nil {
			out.out = outFile
		} else {
			out.out = os.Stdout
		}
	}
	if out.errOut == nil {
		if errOut != nil {
			out.errOut = errOut
		} else {
			out.errOut = os.Stderr
		}
	}
	if out.isTerminal == nil {
		out.isTerminal = func(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }
	}
	if out.getState == nil {
		out.getState = term.GetState
	}
	if out.restoreState == nil {
		out.restoreState = term.Restore
	}
	if out.openReader == nil {
		out.openReader = uv.NewCancelReader
	}
	if out.releaseWait <= 0 {
		out.releaseWait = 5 * time.Second
	}
	if out.waitFinish == nil {
		out.waitFinish = func(done <-chan struct{}) { <-done }
	}
	if out.runProgram == nil {
		out.runProgram = func(ctx context.Context, m tea.Model, in io.Reader, out io.Writer) error {
			opts := []tea.ProgramOption{tea.WithContext(ctx), tea.WithInput(in), tea.WithOutput(out)}
			if nc, ok := m.(noColorModel); ok && nc.noColorEnabled() {
				opts = append(opts, tea.WithColorProfile(colorprofile.Ascii))
			}
			if _, err := tea.NewProgram(m, opts...).Run(); err != nil {
				return fmt.Errorf("run the launcher: %w", err)
			}
			return nil
		}
	}
	return out
}

type stuckLauncherError struct {
	*client.UserError
	cause error
}

func (e stuckLauncherError) Unwrap() []error {
	if e.cause != nil {
		return []error{e.UserError, client.ErrAttachReaderStuck, keyread.ErrStuck, e.cause}
	}
	return []error{e.UserError, client.ErrAttachReaderStuck, keyread.ErrStuck}
}

func stuckLauncherBusyError(cause error) error {
	return stuckLauncherError{
		UserError: &client.UserError{
			Msg:  "the terminal's reader from an earlier session is still running",
			Hint: brand.Name + " ls (lists the sessions in a new command)",
			Code: "terminal_busy",
		},
		cause: cause,
	}
}

func stuckLauncherAttachError(pa *pendingAttach) error {
	return stuckLauncherError{
		UserError: &client.UserError{
			Msg:  "the terminal's reader from the launcher is still running",
			Hint: brand.Name + " attach " + client.CommandTarget(pa.host, pa.id) + " (attaches in a new command)",
			Code: "terminal_busy",
		},
	}
}

// launcherInput owns the launcher's CancelReader on in. It satisfies Bubble
// Tea's term.File interface (Read, Write, Close, Fd) so Bubble Tea saves and
// restores raw mode on in, while omitting Name() so Bubble Tea's internal
// uv.NewCancelReader uses a pass-through reader rather than opening a second
// native reader on top of cr.
type launcherInput struct {
	in       *os.File
	original *term.State
	deps     launcherDeps

	mu         sync.Mutex
	cr         cancelreader.CancelReader
	reading    bool
	stopping   bool
	finished   bool
	wasStuck   bool
	readDone   chan struct{}
	finishDone chan struct{}
}

func startLauncherInput(in *os.File, deps launcherDeps) (*launcherInput, error) {
	deps = deps.resolve()
	if err := keyread.CheckStuck(in); err != nil {
		return nil, stuckLauncherBusyError(err)
	}
	original, err := deps.getState(int(in.Fd()))
	if err != nil {
		return nil, fmt.Errorf("save the terminal mode: %w", err)
	}
	cr, err := deps.openReader(in)
	if err != nil {
		if original != nil {
			_ = deps.restoreState(int(in.Fd()), original)
		}
		return nil, fmt.Errorf("read the terminal: %w", err)
	}
	return &launcherInput{in: in, original: original, deps: deps, cr: cr}, nil
}

func (li *launcherInput) Read(p []byte) (int, error) {
	li.mu.Lock()
	if li.stopping || li.cr == nil {
		li.mu.Unlock()
		return 0, cancelreader.ErrCanceled
	}
	cr := li.cr
	done := make(chan struct{})
	li.reading = true
	li.readDone = done
	li.mu.Unlock()

	defer func() {
		li.mu.Lock()
		li.reading = false
		close(done)
		li.mu.Unlock()
	}()
	return cr.Read(p) //nolint:wrapcheck // pass CancelReader errors directly to Bubble Tea
}

func (li *launcherInput) Write(p []byte) (int, error) {
	return li.in.Write(p) //nolint:wrapcheck // pass terminal writes directly
}

func (li *launcherInput) Close() error { return nil }

func (li *launcherInput) Fd() uintptr { return li.in.Fd() }

func (li *launcherInput) stopCurrent() bool {
	li.mu.Lock()
	li.stopping = true
	cr, reading, done := li.cr, li.reading, li.readDone
	li.cr = nil
	li.mu.Unlock()
	if cr == nil {
		return false
	}
	if !reading {
		_ = cr.Close()
		return false
	}
	var cause error
	if cr.Cancel() {
		select {
		case <-done:
			_ = cr.Close()
			return false
		case <-time.After(li.deps.releaseWait):
			cause = keyread.ErrReadGoesOn
		}
	} else {
		select {
		case <-done:
			_ = cr.Close()
			return false
		default:
			cause = keyread.ErrCannotCancel
		}
	}
	keyread.HoldStuck(li.in, cr.Close, done, cause)
	return true
}

// finish joins the launcher's one stop and reports its final stuck result.
// Terminal restoration belongs to the outer runner after Program.Run, so a
// late handoff command cannot change the next terminal owner's mode.
func (li *launcherInput) finish() bool {
	li.mu.Lock()
	if li.finished {
		done := li.finishDone
		li.mu.Unlock()
		li.deps.waitFinish(done)
		li.mu.Lock()
		stuck := li.wasStuck
		li.mu.Unlock()
		return stuck
	}
	li.finished = true
	li.finishDone = make(chan struct{})
	li.mu.Unlock()

	stuck := li.stopCurrent()
	li.mu.Lock()
	li.wasStuck = stuck
	close(li.finishDone)
	li.mu.Unlock()
	return stuck
}

func (li *launcherInput) pauseForExec() error {
	if li.stopCurrent() {
		return stuckLauncherBusyError(nil)
	}
	return nil
}

func (li *launcherInput) resumeAfterExec() error {
	if err := keyread.CheckStuck(li.in); err != nil {
		return stuckLauncherBusyError(err)
	}
	cr, err := li.deps.openReader(li.in)
	if err != nil {
		return fmt.Errorf("read the terminal: %w", err)
	}
	li.mu.Lock()
	li.cr = cr
	li.stopping = false
	li.mu.Unlock()
	return nil
}

type terminalRestoreError struct {
	*client.UserError
	cause error
}

func (e terminalRestoreError) Unwrap() []error { return []error{e.UserError, e.cause} }

func newTerminalRestoreError(err error) error {
	return terminalRestoreError{
		UserError: &client.UserError{
			Msg:  "could not restore the terminal: " + err.Error(),
			Hint: "Run reset in this terminal, or open a new terminal.",
			Code: "terminal_restore_failed",
		},
		cause: err,
	}
}

func (li *launcherInput) restoreTerminal() error {
	if li.original == nil {
		return nil
	}
	orig := li.original
	li.original = nil
	if err := li.deps.restoreState(int(li.in.Fd()), orig); err != nil {
		return newTerminalRestoreError(err)
	}
	return nil
}
