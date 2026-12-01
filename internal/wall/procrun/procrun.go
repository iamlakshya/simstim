// Package procrun provides child-process lifecycle, bounded command execution,
// and IPC socketpair helpers for host wall drivers.
package procrun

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

const (
	defaultBoundedBufferBytes = 8 << 10
	// DefaultReapWaitDelay bounds how long cmd.Wait drains inherited stdout/stderr
	// pipes after the direct child exits when a detached descendant still holds
	// a pipe open.
	DefaultReapWaitDelay = 500 * time.Millisecond
)

var waitUnreapedFn = waitUnreaped

// CgroupController is the subset of *wall.ChildCgroup used for freezing,
// thawing and removing a sandbox's delegated child cgroup.
type CgroupController interface {
	Freeze(ctx context.Context) error
	Thaw() error
	Remove() error
}

// ExitFrom converts an exec.Cmd.Wait error into a wall.Exit value.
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

// BoundedBuffer retains the first Limit bytes written to it safely across
// concurrent goroutines. A zero Limit defaults to 8 KiB.
type BoundedBuffer struct {
	mu    sync.Mutex
	limit int
	b     strings.Builder
}

// NewBoundedBuffer returns a BoundedBuffer that retains up to limit bytes.
func NewBoundedBuffer(limit int) *BoundedBuffer {
	return &BoundedBuffer{limit: limit}
}

func (b *BoundedBuffer) capBytes() int {
	if b.limit > 0 {
		return b.limit
	}
	return defaultBoundedBufferBytes
}

// Write appends up to the remaining capacity and always reports len(p), nil
// so subprocess stderr/stdout writes never block on buffer overflow.
func (b *BoundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.capBytes() - b.b.Len()
	if rem > 0 {
		if len(p) > rem {
			b.b.Write(p[:rem])
		} else {
			b.b.Write(p)
		}
	}
	return len(p), nil
}

// String returns the retained bytes as a string.
func (b *BoundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// ProcessGuard synchronises numeric PID signalling against cmd.Wait() reaping
// so callers never signal a recycled PID after the child exits.
type ProcessGuard struct {
	mu     sync.RWMutex
	pid    int
	exited bool
}

// SetPID records the live child PID immediately after cmd.Start().
func (g *ProcessGuard) SetPID(pid int) {
	g.mu.Lock()
	g.pid = pid
	g.exited = false
	g.mu.Unlock()
}

// PID returns the live child PID, or 0 before start or after exit.
func (g *ProcessGuard) PID() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.exited {
		return 0
	}
	return g.pid
}

// WithLivePID runs fn with the live child PID while holding a read lock that
// prevents Reap from releasing the PID back to the OS via cmd.Wait(). It
// returns ran=false without calling fn if done is already closed or the child
// has already exited.
func (g *ProcessGuard) WithLivePID(done <-chan struct{}, fn func(pid int) error) (ran bool, err error) {
	if isClosed(done) {
		return false, nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.exited || g.pid <= 0 || isClosed(done) {
		return false, nil
	}
	return true, fn(g.pid)
}

// Reap waits until cmd exits without reaping it yet (on Linux via
// waitid(WEXITED|WNOWAIT) and on BSD/macOS via kqueue NOTE_EXIT), terminates
// any surviving descendants in cmd's own process group while the PID is still
// reserved, marks the PID invalidated under the exclusive lock so no
// concurrent WithLivePID can signal a recycled PID, and then calls cmd.Wait()
// to reap the zombie and collect its exit status. If the non-reaping exit
// watch fails (or is unsupported on the host OS), the PID stays valid for
// WithLivePID until cmd.Wait() completes.
func (g *ProcessGuard) Reap(cmd *exec.Cmd) error {
	var pid int
	if cmd != nil && cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	observed := pid > 0 && waitUnreapedFn(pid)
	if observed {
		killOwnedProcessGroup(cmd, pid)
		g.invalidate()
	}
	err := cmd.Wait()
	if !observed {
		g.invalidate()
	}
	if err != nil {
		return fmt.Errorf("wait child process: %w", err)
	}
	return nil
}

func (g *ProcessGuard) invalidate() {
	g.mu.Lock()
	g.exited = true
	g.pid = 0
	g.mu.Unlock()
}

func isClosed(ch <-chan struct{}) bool {
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
