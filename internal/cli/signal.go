package cli

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// SIGINT and SIGTERM cancel a run: the command's context ends, the client
// prints the cancel and closes its debug file, and the run exits with 130
// (docs/contributing/cli-spec.md 5.1). An attach puts the terminal in raw
// mode, so there Ctrl+C is a byte for the agent, not a signal.

type signalStateKey struct{}

// signalState holds the per-invocation interruption channel created by listen
// so repeated in-process invocations never share or leak signal state.
type signalState struct {
	ch   chan struct{}
	once sync.Once
}

func newSignalState() *signalState {
	return &signalState{ch: make(chan struct{})}
}

func (s *signalState) close() {
	if s == nil {
		return
	}
	s.once.Do(func() { close(s.ch) })
}

func (s *signalState) signalled() bool {
	if s == nil {
		return false
	}
	select {
	case <-s.ch:
		return true
	default:
		return false
	}
}

func withSignalState(ctx context.Context, st *signalState) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, signalStateKey{}, st)
}

func signalStateFrom(ctx context.Context) *signalState {
	if ctx == nil {
		return nil
	}
	st, _ := ctx.Value(signalStateKey{}).(*signalState)
	return st
}

// listen returns a context that ends at the first SIGINT or SIGTERM, and a
// function that stops listening and waits for the listener goroutine to exit.
// After the first signal, signal delivery is stopped immediately so a second
// signal ends the client at once.
func listen() (context.Context, func()) {
	st := newSignalState()
	ctx, cancel := context.WithCancel(withSignalState(context.Background(), st))
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-sigs:
			signal.Stop(sigs)
			endAtSignal(st, cancel)
		case <-ctx.Done():
			signal.Stop(sigs)
		}
	}()
	var stopOnce sync.Once
	return ctx, func() {
		stopOnce.Do(func() {
			signal.Stop(sigs)
			cancel()
			<-done
		})
	}
}

// endAtSignal ends the command's context with cancel, and then closes the
// invocation's interruption channel. The order matters: a command that sees
// the channel closed can return before this goroutine runs on, and Main reads
// the end of the context to give 130.
func endAtSignal(st *signalState, cancel context.CancelFunc) {
	cancel()
	st.close()
}
