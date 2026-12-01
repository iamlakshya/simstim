package microvm

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/wall"
)

// WaitPoll waits for d or returns ctx.Err() immediately if ctx ends first.
func WaitPoll(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

const (
	// MaxVMMStderrBytes caps retained VMM stderr per spec 20.3 (64 KiB).
	MaxVMMStderrBytes = 64 << 10
	// DefaultStopGrace is the default graceful shutdown wait before forced kill.
	DefaultStopGrace = 5 * time.Second
)

// BootTimings records per-phase start durations for a microvm boot (spec 12).
type BootTimings struct {
	VMMUp     time.Duration
	GuestInit time.Duration
	Total     time.Duration
}

// VMMProcess tracks one supervised VMM child process, its bounded stderr tail,
// reaping goroutine and exit state.
type VMMProcess struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	stderr *TailBuffer
	exited chan struct{}
	done   chan struct{}
	exit   wall.Exit
}

// NewVMMProcess creates an unstarted VMMProcess tracker.
func NewVMMProcess() *VMMProcess {
	return &VMMProcess{
		exited: make(chan struct{}),
		done:   make(chan struct{}),
	}
}

// Attach records cmd and stderr and starts the background reaper goroutine.
func (p *VMMProcess) Attach(cmd *exec.Cmd, stderr *TailBuffer) {
	p.mu.Lock()
	p.cmd = cmd
	p.stderr = stderr
	p.mu.Unlock()
	go p.reap(cmd)
}

func (p *VMMProcess) reap(cmd *exec.Cmd) {
	err := cmd.Wait()
	close(p.exited)
	ex := ExitFrom(err)
	p.mu.Lock()
	p.exit = ex
	p.mu.Unlock()
	close(p.done)
}

// Done returns a channel closed once the process has been reaped and exit recorded.
func (p *VMMProcess) Done() <-chan struct{} { return p.done }

// Exited returns a channel closed as soon as cmd.Wait returns.
func (p *VMMProcess) Exited() <-chan struct{} { return p.exited }

// Cmd returns the attached *exec.Cmd, or nil before Attach.
func (p *VMMProcess) Cmd() *exec.Cmd {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cmd
}

// Kill terminates the VMM process group immediately and waits for exit.
func (p *VMMProcess) Kill() error {
	select {
	case <-p.done:
		return nil
	default:
	}
	cmd := p.Cmd()
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	select {
	case <-p.exited:
	default:
		KillProcessGroup(cmd.Process)
	}
	<-p.done
	return nil
}

// Wait blocks until the VMM exits and returns its exit status.
func (p *VMMProcess) Wait() wall.Exit {
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exit
}

// ExitIf returns the recorded exit status when exited is true, else zero Exit.
func (p *VMMProcess) ExitIf(exited bool) wall.Exit {
	if !exited {
		return wall.Exit{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exit
}

// Stderr returns the capped VMM stderr tail captured during the run.
func (p *VMMProcess) Stderr() string {
	p.mu.Lock()
	tb := p.stderr
	p.mu.Unlock()
	if tb == nil {
		return ""
	}
	return tb.String()
}

// ExitFrom converts an exec.Cmd.Wait error into a wall.Exit.
func ExitFrom(err error) wall.Exit {
	if err == nil {
		return wall.Exit{}
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return wall.Exit{Code: 1, Err: err}
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return wall.Exit{Code: 128 + int(ws.Signal()), Signal: ws.Signal().String(), Err: err}
	}
	return wall.Exit{Code: ee.ExitCode(), Err: err}
}

// StartFailureDetail summarises why a VMM failed to boot from its stderr tail
// or exit status.
func StartFailureDetail(stderrText string, ex wall.Exit) string {
	if line := LastNonEmptyLine(stderrText); line != "" {
		return line
	}
	if ex.Signal != "" {
		return "signal " + ex.Signal
	}
	if ex.Code != 0 {
		return fmt.Sprintf("exit code %d", ex.Code)
	}
	return ""
}

// LastNonEmptyLine returns the final non-blank trimmed line in s.
func LastNonEmptyLine(s string) string {
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(lines[i]); t != "" {
			return t
		}
	}
	return ""
}

// TailBuffer keeps the last cap bytes written to it (thread-safe).
type TailBuffer struct {
	mu  sync.Mutex
	cap int
	buf []byte
}

// NewTailBuffer constructs a TailBuffer capped at limit bytes.
func NewTailBuffer(limit int) *TailBuffer {
	return &TailBuffer{cap: limit}
}

func (t *TailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(p)
	if n >= t.cap {
		t.buf = append(t.buf[:0], p[n-t.cap:]...)
		return n, nil
	}
	if len(t.buf)+n > t.cap {
		drop := len(t.buf) + n - t.cap
		copy(t.buf, t.buf[drop:])
		t.buf = t.buf[:len(t.buf)-drop]
	}
	t.buf = append(t.buf, p...)
	return n, nil
}

func (t *TailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}
