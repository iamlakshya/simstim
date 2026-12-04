package client

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/muesli/cancelreader"
	xterm "golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/keyread"
	"github.com/iamlakshya/simstim/internal/keys"
)

// ErrAttachReaderStuck is wrapped when an earlier Attach on the same file
// could not stop its terminal reader and that read is still running.
var ErrAttachReaderStuck = errors.New("the terminal's reader from an earlier attach is still running")

type stuckReaderError struct {
	*UserError
	cause error
}

func (e stuckReaderError) Unwrap() []error {
	if e.cause != nil {
		return []error{e.UserError, ErrAttachReaderStuck, e.cause}
	}
	return []error{e.UserError, ErrAttachReaderStuck}
}

const attachTermResetHint = "Run `stty sane` or `reset`, or open a new terminal."

var (
	openAttachReader  = cancelreader.NewReader
	attachReleaseWait = 5 * time.Second
	attachTermRestore = xterm.Restore
)

func attachTerminalRestoreError(err error) error {
	return errors.Join(&UserError{
		Msg:  "could not restore the terminal from raw mode: " + err.Error(),
		Hint: attachTermResetHint,
		Code: "terminal_restore_failed",
	}, err)
}

func joinAttachTerminalRestoreError(runErr, restoreErr error) error {
	var ue *UserError
	if errors.As(runErr, &ue) {
		return errors.Join(&UserError{
			Msg:  ue.Msg + "; could not restore the terminal from raw mode: " + restoreErr.Error(),
			Hint: attachTermResetHint,
			Code: ue.Code,
			Kind: ue.Kind,
			Data: ue.Data,
		}, runErr, restoreErr)
	}
	return errors.Join(&UserError{
		Msg:  runErr.Error() + "; could not restore the terminal from raw mode: " + restoreErr.Error(),
		Hint: attachTermResetHint,
		Code: "terminal_restore_failed",
	}, runErr, restoreErr)
}

// SetAttachReader replaces the terminal reader factory used by Attach for a
// test and returns a function that restores the previous factory.
func SetAttachReader(f func(io.Reader) (cancelreader.CancelReader, error)) func() {
	old := openAttachReader
	openAttachReader = f
	return func() { openAttachReader = old }
}

func attachErrOut(w io.Writer) io.Writer {
	if w != nil {
		return w
	}
	return os.Stderr
}

// SetAttachReleaseWait changes how long Attach waits for a cancelled reader to
// exit in a test and returns a function that restores the previous duration.
func SetAttachReleaseWait(d time.Duration) func() {
	old := attachReleaseWait
	attachReleaseWait = d
	return func() { attachReleaseWait = old }
}

// checkAttachInput clears any finished reader from an earlier session on in,
// or fails when that earlier read is still running.
func checkAttachInput(in *os.File) error {
	if err := keyread.CheckStuck(in); err != nil {
		return stuckReaderError{
			UserError: &UserError{
				Msg:  "the terminal's reader from an earlier session is still running",
				Hint: "Run " + brand.Name + " attach again in a new command.",
				Code: "terminal_busy",
			},
			cause: err,
		}
	}
	return nil
}

type attachInput struct {
	stream   *keyread.Stream
	readDone <-chan struct{}
}

func (ai *attachInput) err() error {
	if ai == nil || ai.stream == nil {
		return nil
	}
	return ai.stream.Err()
}

// startAttachInput opens the reader but leaves its first read parked until ask.
// The caller can enter raw mode after the factory saves the original state.
func startAttachInput(in *os.File, ch chan []byte, tr *attachTrace) (*attachInput, error) {
	if err := checkAttachInput(in); err != nil {
		return nil, err
	}
	s, err := keyread.StartStream(in, keyread.StreamOptions{
		Open:        openAttachReader,
		Ch:          ch,
		BufSize:     32 << 10,
		ReleaseWait: attachReleaseWait,
		OnRead:      tr.stdin,
	})
	if err != nil {
		return nil, err
	}
	return &attachInput{stream: s, readDone: s.Done()}, nil
}

func (ai *attachInput) ask() {
	if ai != nil && ai.stream != nil {
		ai.stream.Ask()
	}
}

// finish stops the reader before anything else reads or closes the terminal.
// When the read cannot be stopped, the reader stays open and recorded for
// ai.in rather than race with its close, and finish reports stuck = true.
func (ai *attachInput) finish() (stuck bool) {
	if ai == nil || ai.stream == nil {
		return false
	}
	return ai.stream.Finish()
}

// onKeys handles bytes from the local terminal; ok is false when it closed.
// It returns done=true when the attach is over.
func (a *attacher) onKeys(ctx context.Context, b []byte, ok bool, detachTimer, flushTimer *<-chan time.Time) (bool, error) {
	if !ok {
		if err := a.in.err(); err != nil {
			return true, err
		}
		a.res.Detached = true
		return true, nil
	}
	a.tr.took()
	if done, err := a.input(ctx, b, detachTimer); done || err != nil {
		return done, err
	}
	if a.filter.Pending() {
		*flushTimer = time.After(escFlush)
	}
	return false, nil
}

// input handles keys typed by the user. It returns done=true to detach now.
func (a *attacher) input(ctx context.Context, b []byte, detachTimer *<-chan time.Time) (bool, error) {
	for _, p := range a.filter.Feed(b) {
		switch p.Kind {
		case keys.Pass:
			a.sendInput(p.Raw)
		case keys.Paste:
			if err := a.paste(ctx, p); err != nil {
				return true, err
			}
		case keys.Match:
			switch p.Index {
			case 0:
				a.detachKey(p, detachTimer)
			case 1:
				if err := a.imageKey(ctx, p); err != nil {
					return true, err
				}
			}
		}
	}
	return false, nil
}

// detachKey handles the detach key. One press arms a short timer, and the
// attach ends when it fires; a second press within it sends the key itself
// to the agent. A release or repeat follows its press: swallowed or sent.
func (a *attacher) detachKey(p keys.Piece, detachTimer *<-chan time.Time) {
	if p.Release || p.Repeat {
		if !a.swallow[0] {
			a.sendInput(p.Raw)
		}
		return
	}
	if *detachTimer != nil {
		// A second press: send the key itself to the agent.
		*detachTimer = nil
		a.swallow[0] = false
		a.sendInput(p.Raw)
		return
	}
	a.swallow[0] = true
	*detachTimer = time.After(doubleTap)
}

// imageKey handles the image paste key: with an image on the clipboard it
// uploads it, and otherwise the key goes to the agent as it is.
func (a *attacher) imageKey(ctx context.Context, p keys.Piece) error {
	if p.Release || p.Repeat {
		if !a.swallow[1] {
			a.sendInput(p.Raw)
		}
		return nil
	}
	img, missingTool := readClipboardImage(ctx)
	if img == nil {
		a.swallow[1] = false
		a.sendInput(p.Raw)
		if missingTool && linuxHasDisplay(ctx) && !a.clipImageToolNoted {
			a.clipImageToolNoted = true
			return a.notify(ctx, missingClipboardImageToolNotice(ctx))
		}
		return nil
	}
	a.swallow[1] = true
	if !pasteTypeAllowed(a.walled, a.o.Settings.Sandbox.Paste, img) {
		return a.notify(ctx, `did not upload clipboard image: not a recognised image (PNG, JPEG, GIF, WebP). Try: set paste = "any" under [sandbox] in config.toml.`)
	}
	return a.sendUpload(ctx, "clipboard.png", img)
}
