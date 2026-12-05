package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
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
		if strings.Contains(err.Error(), "Nothing changed") || !strings.Contains(err.Error(), "started box/abcd2345") {
			t.Fatalf("cancel error = %q, want completed started session instead of Nothing changed", err.Error())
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

func TestFinishCancelledCountPreservesRichErrorsAndStopsAutoOnKindCancelled(t *testing.T) {
	t.Run("preserves combinedReportError and UserError on concurrent cancel", func(t *testing.T) {
		cmd := newCmd()
		ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: io.Discard}
		attachIO(cmd, ios)
		cmd.SetContext(withApp(withIO(context.Background(), ios), defaultApp()))

		h := client.Host{Name: "m-job-2", Machine: &client.Machine{Provider: "e2b", ID: "sbx-2"}}
		cleanErr := &engine.Error{Code: "cleanup_failed", Kind: client.KindFailed, Message: "permission denied"}
		comb := newRollbackCleanupError(cmd, h, cancelled(), cleanErr)

		results := []newCountResult{{name: "job-1", host: "m-job-1", session: &client.Session{ID: "abcd2341", Name: "job-1", Agent: "shell"}}}
		got := finishCancelledCount(cmd, results, "", nil, preserveBatchCancelError(cmd, comb), false)
		var ee *engine.Error
		if !errors.As(got, &ee) || ee.Code != "cleanup_failed" {
			t.Fatalf("finishCancelledCount dropped combinedReportError: got %v", got)
		}

		saveErr := &client.UserError{Msg: "could not save hosts.toml", Hint: "Fix hosts.toml.", Code: "machine_save_failed", Kind: client.KindFailed}
		gotSave := finishCancelledCount(cmd, results, "", nil, preserveBatchCancelError(cmd, saveErr), false)
		var ue *client.UserError
		if !errors.As(gotSave, &ue) || ue.Code != "machine_save_failed" {
			t.Fatalf("finishCancelledCount dropped machine_save_failed: got %v", gotSave)
		}
	})

	t.Run("runNewAutoCount stops after first declined paid wake", func(t *testing.T) {
		const gib = int64(1 << 30)
		cloud := client.Host{
			Name:    "cloud",
			Trusted: true,
			Machine: &client.Machine{Provider: "hetzner", ID: "vm-1"},
		}
		var fetchCalls atomic.Int32
		prevFetch := autoFetchFacts
		autoFetchFacts = func(_ context.Context, _ []client.Host, _ time.Duration) map[string]client.FactsResult {
			fetchCalls.Add(1)
			return map[string]client.FactsResult{
				"cloud": {
					Host: cloud, Stopped: true, Cached: true,
					Facts: &api.HostFacts{Arch: "amd64", Level: "microvm", Room: 16 * gib, DiskFree: 40 * gib},
				},
			}
		}
		t.Cleanup(func() { autoFetchFacts = prevFetch })

		tty := true
		var errBuf bytes.Buffer
		cmd := newCmd()
		ios := &IOStreams{
			In:     strings.NewReader("n\nn\nn\n"),
			Out:    io.Discard,
			ErrOut: &errBuf,
			InTTY:  &tty,
			OutTTY: &tty,
			ErrTTY: &tty,
		}
		attachIO(cmd, ios)
		cmd.SetContext(withApp(withIO(context.Background(), ios), defaultApp()))

		err := runNewAutoCount(cmd, parsedNewMode{countMode: true}, newOpts{name: "job", count: 4}, []client.Host{cloud}, client.PlaceRequest{}, client.Settings{}, client.Settings{})
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Kind != client.KindCancelled {
			t.Fatalf("runNewAutoCount err = %#v, want KindCancelled UserError", err)
		}
		if fetchCalls.Load() != 1 {
			t.Fatalf("autoFetchFacts called %d times after declining paid wake, want 1", fetchCalls.Load())
		}
	})
}
