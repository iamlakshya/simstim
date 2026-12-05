package client

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

type stubWaitReadyLifecycle struct {
	transportFn func(ctx context.Context) (Transport, error)
}

func (l *stubWaitReadyLifecycle) Status(context.Context) (string, error) { return MachineRunning, nil }
func (l *stubWaitReadyLifecycle) Start(context.Context) error            { return nil }
func (l *stubWaitReadyLifecycle) Stop(context.Context) error             { return nil }
func (l *stubWaitReadyLifecycle) Destroy(context.Context) error          { return nil }
func (l *stubWaitReadyLifecycle) Transport(ctx context.Context, _ bool) (Transport, error) {
	return l.transportFn(ctx)
}

type stubWaitReadyTransport struct {
	runFn func(ctx context.Context) error
}

func (tr *stubWaitReadyTransport) Run(ctx context.Context, _ string, _ io.Reader) ([]byte, error) {
	return nil, tr.runFn(ctx)
}
func (tr *stubWaitReadyTransport) Start(context.Context, string) (Proc, error) {
	return nil, errors.New("unused")
}
func (tr *stubWaitReadyTransport) ReachHint() string { return "stub" }

func TestWaitReadyBoundsTransportRunAndRetryByLimit(t *testing.T) {
	// 1. Stalled Transport must receive a context bounded by limit.
	var transportHasDeadline bool
	lcStall := &stubWaitReadyLifecycle{
		transportFn: func(ctx context.Context) (Transport, error) {
			_, transportHasDeadline = ctx.Deadline()
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	err := waitReady(context.Background(), Host{Name: "vm"}, lcStall, 30*time.Millisecond)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "start_timeout" {
		t.Fatalf("waitReady(stalled Transport) = %#v, want start_timeout", err)
	}
	if !transportHasDeadline {
		t.Fatal("lc.Transport did not receive a deadline bounded by limit")
	}

	// 2. Command Run whose context expires must not succeed past limit.
	var runDeadline time.Time
	lcSlowRun := &stubWaitReadyLifecycle{
		transportFn: func(context.Context) (Transport, error) {
			return &stubWaitReadyTransport{
				runFn: func(ctx context.Context) error {
					runDeadline, _ = ctx.Deadline()
					<-ctx.Done()
					return ctx.Err()
				},
			}, nil
		},
	}
	before := time.Now()
	err = waitReady(context.Background(), Host{Name: "vm"}, lcSlowRun, 30*time.Millisecond)
	if !errors.As(err, &ue) || ue.Code != "start_timeout" {
		t.Fatalf("waitReady(slow Run) = %#v, want start_timeout", err)
	}
	if runDeadline.IsZero() || runDeadline.Sub(before) > time.Second {
		t.Fatalf("t.Run deadline = %v (delta %v), want bounded near limit", runDeadline, runDeadline.Sub(before))
	}

	// 3. Parent context cancellation returns context.Canceled rather than start_timeout.
	pctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitReady(pctx, Host{Name: "vm"}, lcStall, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("waitReady(canceled parent) = %v, want context.Canceled", err)
	}
}

func TestMachineHintsRejectInvalidHostNames(t *testing.T) {
	bad := Host{Name: "bad host; rm -rf /"}
	_, err := OpenMachine(bad)
	var ue *UserError
	if !errors.As(err, &ue) || strings.Contains(ue.Hint, ";") || !strings.Contains(ue.Hint, "<host>") {
		t.Fatalf("OpenMachine hint = %q, want <host> placeholder", ue.Hint)
	}
	lc := &stubWaitReadyLifecycle{
		transportFn: func(ctx context.Context) (Transport, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	err = waitReady(context.Background(), Host{Name: "-dash"}, lc, 15*time.Millisecond)
	if !errors.As(err, &ue) || strings.Contains(ue.Hint, "-dash") || !strings.Contains(ue.Hint, "<host>") {
		t.Fatalf("waitReady hint = %q, want <host> placeholder", ue.Hint)
	}
}
