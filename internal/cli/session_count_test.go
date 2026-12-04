package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestRunNewCountStopsImmediatelyOnCancellation(t *testing.T) {
	t.Run("cancelled before first session", func(t *testing.T) {
		var calls atomic.Int32
		prev := startCountSession
		startCountSession = func(*cobra.Command, *client.Conn, client.Host, client.NewArgs, *preparedSessionResources) (*client.Session, error) {
			calls.Add(1)
			return &client.Session{ID: "abcd2345", Name: "x"}, nil
		}
		t.Cleanup(func() { startCountSession = prev })

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		var errBuf bytes.Buffer
		cmd := newCmd()
		ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: &errBuf}
		attachIO(cmd, ios)
		cmd.SetContext(withApp(withIO(ctx, ios), defaultApp()))

		prep := &engine.PreparedSessionStart{Host: client.Host{Name: "box"}}
		admitted, err := runNewCount(cmd, appFrom(cmd).engine, prep, newOpts{name: "app", count: 5}, nil, nil)
		if admitted {
			t.Fatal("admitted = true, want false when cancelled before first start")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if calls.Load() != 0 {
			t.Fatalf("startCountSession called %d times on cancelled context, want 0", calls.Load())
		}
	})

	t.Run("cancelled after first session succeeds", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var calls atomic.Int32
		prev := startCountSession
		startCountSession = func(_ *cobra.Command, _ *client.Conn, _ client.Host, a client.NewArgs, _ *preparedSessionResources) (*client.Session, error) {
			n := calls.Add(1)
			if n == 1 {
				cancel()
				return &client.Session{ID: "abcd2345", Name: a.Name, Agent: "shell"}, nil
			}
			return nil, context.Canceled
		}
		t.Cleanup(func() { startCountSession = prev })

		var errBuf bytes.Buffer
		cmd := newCmd()
		ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: &errBuf}
		attachIO(cmd, ios)
		cmd.SetContext(withApp(withIO(ctx, ios), defaultApp()))

		prep := &engine.PreparedSessionStart{Host: client.Host{Name: "box"}}
		admitted, err := runNewCount(cmd, appFrom(cmd).engine, prep, newOpts{name: "app", count: 5}, nil, nil)
		if !admitted {
			t.Fatal("admitted = false, want true after first session started")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("startCountSession called %d times, want 1 (must stop before iteration 2)", calls.Load())
		}
		if !strings.Contains(errBuf.String(), "Started box/abcd2345 (app-1, shell).") {
			t.Fatalf("stderr missing started session before cancel:\n%s", errBuf.String())
		}
	})

	t.Run("cancelled mid-iteration stops remaining indices", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var calls atomic.Int32
		prev := startCountSession
		startCountSession = func(*cobra.Command, *client.Conn, client.Host, client.NewArgs, *preparedSessionResources) (*client.Session, error) {
			calls.Add(1)
			cancel()
			return nil, context.Canceled
		}
		t.Cleanup(func() { startCountSession = prev })

		cmd := newCmd()
		ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: io.Discard}
		attachIO(cmd, ios)
		cmd.SetContext(withApp(withIO(ctx, ios), defaultApp()))

		prep := &engine.PreparedSessionStart{Host: client.Host{Name: "box"}}
		admitted, err := runNewCount(cmd, appFrom(cmd).engine, prep, newOpts{name: "app", count: 5}, nil, nil)
		if admitted {
			t.Fatal("admitted = true, want false")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("startCountSession called %d times, want 1", calls.Load())
		}
	})
}

func TestReportNewCountResultsPrintsDistinctHintsAndDeduplicatesRepeats(t *testing.T) {
	var errBuf bytes.Buffer
	cmd := newCmd()
	ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: &errBuf}
	attachIO(cmd, ios)
	cmd.SetContext(withApp(withIO(context.Background(), ios), defaultApp()))

	errA := &client.UserError{Msg: "out of room", Hint: "Stop a session you do not need.", Code: "no_room", Kind: client.KindFailed}
	errADup := &client.UserError{Msg: "still out of room", Hint: "Stop a session you do not need.", Code: "no_room", Kind: client.KindFailed}
	errB := &client.UserError{Msg: "helper is too old", Hint: "Upgrade the host helper.", Code: "helper_old", Kind: client.KindRefused}

	results := []newCountResult{
		{name: "app-1", host: "box", session: &client.Session{ID: "abcd2345", Name: "app-1", Agent: "shell"}},
		{name: "app-2", err: errA},
		{name: "app-3", err: errADup},
		{name: "app-4", err: errB},
	}

	err := reportNewCountResults(cmd, results, "box", errA, false)
	var se silentError
	if !errors.As(err, &se) || se.code != exitCode(client.KindFailed) {
		t.Fatalf("reportNewCountResults err = %#v, want silentError exit %d", err, exitCode(client.KindFailed))
	}
	got := errBuf.String()
	if strings.Count(got, "Try: Stop a session you do not need.") != 1 {
		t.Fatalf("expected deduplicated first hint once, got:\n%s", got)
	}
	if strings.Count(got, "Try: Upgrade the host helper.") != 1 {
		t.Fatalf("expected distinct subsequent hint to be printed, got:\n%s", got)
	}
}
