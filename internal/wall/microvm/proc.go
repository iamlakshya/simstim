package microvm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/ring"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/procrun"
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
	// vmmStderrWaitDelay bounds how long cmd.Wait drains inherited stderr pipes
	// after the VMM process exits (for example if a detached descendant keeps
	// stderr open).
	vmmStderrWaitDelay = 2 * time.Second
	// defaultKillWaitTimeout bounds how long VMMProcess.Kill waits for reap
	// after sending SIGKILL to the VMM process group.
	defaultKillWaitTimeout = 5 * time.Second
)

// BootTimings records per-phase start durations for a microvm boot (spec 12).
type BootTimings struct {
	VMMUp     time.Duration
	GuestInit time.Duration
	Total     time.Duration
}

// VMMProcess tracks one supervised VMM child process, its bounded stderr tail,
// PID-safe reaping goroutine and exit state.
type VMMProcess struct {
	mu          sync.Mutex
	cmd         *exec.Cmd
	stderr      *TailBuffer
	guard       procrun.ProcessGuard
	exited      chan struct{}
	done        chan struct{}
	exit        wall.Exit
	killTimeout time.Duration       // optional test override; defaults to defaultKillWaitTimeout
	killGroupFn func(pid int) error // optional test override; defaults to killProcessGroupPID
}

// NewVMMProcess creates an unstarted VMMProcess tracker.
func NewVMMProcess() *VMMProcess {
	return &VMMProcess{
		exited: make(chan struct{}),
		done:   make(chan struct{}),
	}
}

// Attach records cmd and stderr, registers the live PID with ProcessGuard, and
// starts the background reaper goroutine.
func (p *VMMProcess) Attach(cmd *exec.Cmd, stderr *TailBuffer) {
	p.mu.Lock()
	p.cmd = cmd
	p.stderr = stderr
	if cmd != nil && cmd.Process != nil {
		p.guard.SetPID(cmd.Process.Pid)
	}
	p.mu.Unlock()
	go p.reap(cmd)
}

func (p *VMMProcess) reap(cmd *exec.Cmd) {
	err := p.guard.Reap(cmd)
	close(p.exited)
	ex := procrun.ExitFrom(err)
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

// Signal delivers sig to the VMM process only while its PID is still live and
// unreaped, preventing signals from racing cmd.Wait() onto a recycled PID.
func (p *VMMProcess) Signal(sig os.Signal) error {
	cmd := p.Cmd()
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	_, err := p.guard.WithLivePID(p.done, func(pid int) error {
		return signalLiveProcess(pid, cmd.Process, sig)
	})
	return err
}

// Kill terminates the VMM process group immediately without racing reaping,
// waits up to killTimeout for the reaper to finish, and returns any signalling
// or bounded-wait timeout failure.
func (p *VMMProcess) Kill() error {
	select {
	case <-p.done:
		return nil
	default:
	}
	p.mu.Lock()
	cmd := p.cmd
	killFn := p.killGroupFn
	timeout := p.killTimeout
	p.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if timeout <= 0 {
		timeout = defaultKillWaitTimeout
	}
	_, killErr := p.guard.WithLivePID(p.done, func(pid int) error {
		if killFn != nil {
			return killFn(pid)
		}
		return killProcessGroupForProcess(pid, cmd.Process)
	})
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-p.done:
		return killErr
	case <-timer.C:
		waitErr := HintError("VMM process did not exit within "+timeout.String()+" after SIGKILL", "Inspect running VMM processes with ps.")
		if killErr != nil {
			return errors.Join(killErr, waitErr)
		}
		return waitErr
	}
}

// Wait blocks until the VMM exits and returns its exit status.
func (p *VMMProcess) Wait() wall.Exit {
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exit
}

// ExitStatus returns the recorded exit status and true once the VMM has been
// reaped, or a zero Exit and false while it is still running.
func (p *VMMProcess) ExitStatus() (wall.Exit, bool) {
	select {
	case <-p.done:
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.exit, true
	default:
		return wall.Exit{}, false
	}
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

const (
	maxFailureDetailLines = 3
	maxFailureDetailRunes = 320
)

// StartFailureDetail summarises why a VMM failed to boot from its exit status
// and stderr tail. Trailing pure "Try:" footer lines are skipped when earlier
// stderr lines carry the actual diagnostic error.
func StartFailureDetail(stderrText string, ex wall.Exit) string {
	exitPart := formatExitDetail(ex)
	stderrPart := summariseFailureStderr(stderrText)
	switch {
	case exitPart != "" && stderrPart != "":
		return exitPart + ": " + stderrPart
	case stderrPart != "":
		return stderrPart
	default:
		return exitPart
	}
}

func formatExitDetail(ex wall.Exit) string {
	if ex.Signal != "" {
		return "signal " + ex.Signal
	}
	if ex.Code != 0 {
		return fmt.Sprintf("exit code %d", ex.Code)
	}
	return ""
}

func summariseFailureStderr(s string) string {
	rawLines := strings.Split(s, "\n")
	lines := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		if t := strings.TrimSpace(line); t != "" {
			lines = append(lines, t)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	for len(lines) > 1 && strings.HasPrefix(lines[len(lines)-1], "Try:") {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > maxFailureDetailLines {
		lines = lines[len(lines)-maxFailureDetailLines:]
	}
	return truncateFailureRunes(strings.Join(lines, "; "), maxFailureDetailRunes)
}

func truncateFailureRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes-1]) + "…"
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

// TailBuffer keeps the last trailing bytes written to it (thread-safe).
type TailBuffer = ring.TailBuffer

// NewTailBuffer constructs a TailBuffer capped at limit bytes.
func NewTailBuffer(limit int) *TailBuffer {
	return ring.NewTailBuffer(limit)
}
