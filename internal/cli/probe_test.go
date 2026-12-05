package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/keys"
)

func TestRunTerminalProbeRestoreErrorsAndHints(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "tty-stub-*")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	tty := true
	baseOps := func(restoreFn func(int, *term.State) error, readFn func(context.Context, keys.CancelReader, time.Duration) ([]byte, error)) terminalProbeOps {
		return terminalProbeOps{
			checkStuck: func(*os.File) error { return nil },
			getState:   func(int) (*term.State, error) { return &term.State{}, nil },
			makeRaw:    func(int) (*term.State, error) { return &term.State{}, nil },
			restore:    restoreFn,
			openInput:  func(io.Reader) (keys.CancelReader, func(), error) { return nil, func() {}, nil },
			readReply:  readFn,
		}
	}

	t.Run("restore failure after clean probe returns terminal_restore_failed", func(t *testing.T) {
		var out bytes.Buffer
		ios := &IOStreams{In: f, Out: &out, ErrOut: &bytes.Buffer{}, InTTY: &tty, OutTTY: &tty, ErrTTY: &tty}
		restoreCalls := 0
		ops := baseOps(
			func(int, *term.State) error {
				restoreCalls++
				return errors.New("ioctl EIO")
			},
			func(context.Context, keys.CancelReader, time.Duration) ([]byte, error) {
				return []byte("\x1b[?62c"), nil
			},
		)
		err := runTerminalProbeWith(context.Background(), ios, false, ops)
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "terminal_restore_failed" || !strings.Contains(ue.Hint, "stty sane") {
			t.Fatalf("restore failure err = %#v, want terminal_restore_failed with stty sane hint", err)
		}
		if restoreCalls < 2 {
			t.Fatalf("restoreCalls = %d, want retry attempt on failure", restoreCalls)
		}
		if strings.Contains(out.String(), "What this terminal supports") {
			t.Fatalf("printed report while terminal remained in raw mode: %q", out.String())
		}
	})

	t.Run("transient restore failure recovers on retry and prints report", func(t *testing.T) {
		var out bytes.Buffer
		ios := &IOStreams{In: f, Out: &out, ErrOut: &bytes.Buffer{}, InTTY: &tty, OutTTY: &tty, ErrTTY: &tty}
		restoreCalls := 0
		ops := baseOps(
			func(int, *term.State) error {
				restoreCalls++
				if restoreCalls == 1 {
					return errors.New("EINTR")
				}
				return nil
			},
			func(context.Context, keys.CancelReader, time.Duration) ([]byte, error) {
				return []byte("\x1b[?62c"), nil
			},
		)
		if err := runTerminalProbeWith(context.Background(), ios, false, ops); err != nil {
			t.Fatalf("transient restore retry failed: %v", err)
		}
		if restoreCalls != 2 {
			t.Fatalf("restoreCalls = %d, want 2 (initial fail + retry success)", restoreCalls)
		}
		if !strings.Contains(out.String(), "What this terminal supports") {
			t.Fatalf("missing probe report after retry recovery: %q", out.String())
		}
	})

	t.Run("read failure plus restore failure joins both and avoids --yes/--confirm hint", func(t *testing.T) {
		ios := &IOStreams{In: f, Out: &bytes.Buffer{}, ErrOut: &bytes.Buffer{}, InTTY: &tty, OutTTY: &tty, ErrTTY: &tty}
		readBoom := errors.New("read failed")
		restoreBoom := errors.New("restore failed")

		// Read failure alone uses doctor terminal hint, not --yes/--confirm.
		errOnlyRead := runTerminalProbeWith(context.Background(), ios, false, baseOps(
			func(int, *term.State) error { return nil },
			func(context.Context, keys.CancelReader, time.Duration) ([]byte, error) { return nil, readBoom },
		))
		var ue *client.UserError
		if !errors.As(errOnlyRead, &ue) || ue.Code != "terminal_failed" {
			t.Fatalf("read error = %#v, want terminal_failed", errOnlyRead)
		}
		if strings.Contains(ue.Hint, "--yes") || strings.Contains(ue.Hint, "--confirm") || !strings.Contains(ue.Hint, brand.Name+" doctor terminal") {
			t.Fatalf("doctor terminal hint = %q, want doctor terminal guidance without --yes/--confirm", ue.Hint)
		}

		// Read failure combined with restore failure preserves both errors and reset guidance.
		errBoth := runTerminalProbeWith(context.Background(), ios, false, baseOps(
			func(int, *term.State) error { return restoreBoom },
			func(context.Context, keys.CancelReader, time.Duration) ([]byte, error) { return nil, readBoom },
		))
		if !errors.Is(errBoth, restoreBoom) || !errors.As(errBoth, &ue) || !strings.Contains(ue.Hint, "stty sane") || !strings.Contains(ue.Msg, "read failed") {
			t.Fatalf("joined read+restore err = %#v, want joined terminal_failed with stty sane hint", errBoth)
		}
	})

	t.Run("cancellation and deadline preserve simultaneous restore failure, hint and exit status", func(t *testing.T) {
		ios := &IOStreams{In: f, Out: &bytes.Buffer{}, ErrOut: &bytes.Buffer{}, InTTY: &tty, OutTTY: &tty, ErrTTY: &tty}
		restoreBoom := errors.New("tcsetattr EIO")

		// Context cancelled + restore failure -> errors.Is both, KindCancelled (130), stty sane hint even when signalled.
		cctx, cancel := context.WithCancel(context.Background())
		errCancel := runTerminalProbeWith(cctx, ios, false, baseOps(
			func(int, *term.State) error { return restoreBoom },
			func(context.Context, keys.CancelReader, time.Duration) ([]byte, error) {
				cancel()
				return nil, context.Canceled
			},
		))
		if !errors.Is(errCancel, context.Canceled) || !errors.Is(errCancel, restoreBoom) {
			t.Fatalf("cancel+restore err = %#v, want both context.Canceled and restoreBoom", errCancel)
		}
		for _, signalled := range []bool{false, true} {
			var errBuf bytes.Buffer
			code := printError(&errBuf, errCancel, nil, false, signalled)
			if code != client.KindCancelled.ExitCode() {
				t.Fatalf("cancel+restore (signalled=%v) exit code = %d, want %d", signalled, code, client.KindCancelled.ExitCode())
			}
			got := errBuf.String()
			if !strings.Contains(got, "tcsetattr EIO") || !strings.Contains(got, "stty sane") {
				t.Fatalf("cancel+restore (signalled=%v) output missing restore failure or reset hint:\n%s", signalled, got)
			}
		}

		// Deadline exceeded + restore failure -> errors.Is both, KindTimeout (124), stty sane hint.
		errDeadline := runTerminalProbeWith(context.Background(), ios, false, baseOps(
			func(int, *term.State) error { return restoreBoom },
			func(context.Context, keys.CancelReader, time.Duration) ([]byte, error) {
				return nil, context.DeadlineExceeded
			},
		))
		if !errors.Is(errDeadline, context.DeadlineExceeded) || !errors.Is(errDeadline, restoreBoom) {
			t.Fatalf("deadline+restore err = %#v, want both context.DeadlineExceeded and restoreBoom", errDeadline)
		}
		var errBuf bytes.Buffer
		code := printError(&errBuf, errDeadline, nil, false, false)
		if code != client.KindTimeout.ExitCode() {
			t.Fatalf("deadline+restore exit code = %d, want %d", code, client.KindTimeout.ExitCode())
		}
		got := errBuf.String()
		if !strings.Contains(got, "tcsetattr EIO") || !strings.Contains(got, "stty sane") {
			t.Fatalf("deadline+restore output missing restore failure or reset hint:\n%s", got)
		}
	})
}
