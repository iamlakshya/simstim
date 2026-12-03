package e2b

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// signalMaxAttempts and signalRetryDelay bound transient SendSignal retries.
// Tests may override them.
var (
	signalMaxAttempts = 2
	signalRetryDelay  = 100 * time.Millisecond
)

// Kill ends the command: SIGKILL through envd, and the stream is dropped.
func (p *proc) Kill() { p.kill(context.Background()) }

// kill is Kill with ctx's values. The SIGKILL goes out even when ctx has
// ended, which is when a command most needs it. A second kill waits for the
// first.
func (p *proc) kill(ctx context.Context) {
	p.killing.Store(true)
	p.killed.Do(func() {
		p.unregisterAfter()
		_ = p.signal(ctx)
		p.cancel()
		if p.stdoutR != nil {
			_ = p.stdoutR.CloseWithError(io.ErrClosedPipe)
		}
		if p.inDone != nil {
			<-p.inDone
		}
	})
}

// signal sends SIGKILL through envd until envd confirms it (or reports
// not_found, or the command exits), retrying bounded transient failures.
// Concurrent callers share one in-flight attempt; once confirmed, later calls
// return nil without sending a duplicate signal.
func (p *proc) signal(ctx context.Context) error {
	p.signalMu.Lock()
	defer p.signalMu.Unlock()
	if p.signalConfirmed || p.exited() {
		p.signalConfirmed = true
		p.setSignalErr(nil)
		return nil
	}
	attempts := max(1, signalMaxAttempts)
	var lastErr error
	for attempt := range attempts {
		if p.exited() {
			p.signalConfirmed = true
			p.setSignalErr(nil)
			return nil
		}
		err := p.sendSignalOnce(ctx)
		if err == nil || isNotFoundRPC(err) {
			p.signalConfirmed = true
			p.setSignalErr(nil)
			return nil
		}
		lastErr = err
		if attempt+1 < attempts && signalRetryDelay > 0 {
			timer := time.NewTimer(signalRetryDelay)
			select {
			case <-p.done:
				timer.Stop()
			case <-timer.C:
			}
		}
	}
	if p.exited() {
		p.signalConfirmed = true
		p.setSignalErr(nil)
		return nil
	}
	p.setSignalErr(lastErr)
	return lastErr
}

// sendSignalOnce asks envd for one SIGKILL request using the process ID once
// StartEvent has given one, and the request's tag before then.
func (p *proc) sendSignalOnce(ctx context.Context) error {
	sel := selector{Pid: p.pid}
	if sel.Pid == 0 {
		sel = selector{Tag: p.tag}
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return p.e.unary(sctx, "SendSignal", signalRequest{Process: sel, Signal: "SIGNAL_SIGKILL"})
}

func (p *proc) setSignalErr(err error) {
	p.mu.Lock()
	p.signalErr = err
	p.mu.Unlock()
}

func (p *proc) terminationErr() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.exit != nil {
		return nil
	}
	return p.signalErr
}

func isNotFoundRPC(err error) bool {
	var re *rpcError
	return errors.As(err, &re) && re.Code == "not_found"
}

func joinTerminationErr(base, serr error) error {
	if serr == nil {
		return base
	}
	if base == nil {
		return fmt.Errorf("could not confirm remote process stopped: %w", serr)
	}
	if errors.Is(base, serr) {
		return base
	}
	return fmt.Errorf("%w (could not confirm remote process stopped: %w)", base, serr)
}
