//go:build unix

package client

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/muesli/cancelreader"

	"github.com/iamlakshya/simstim/internal/keyread"
	"github.com/iamlakshya/simstim/internal/pty"
)

var openTokenLoginReader = cancelreader.NewReader

func runTokenLoginPlatform(ctx context.Context, argv []string, in io.Reader, filter *TokenStreamFilter) error {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.WaitDelay = 2 * time.Second
	// pty.StartWithSize places cmd in its own session and process group
	// (PGID == PID). Signal the whole process group on cancellation so
	// descendants that ignore SIGHUP cannot outlive the login run.
	cmd.Cancel = func() error {
		if cmd.Process == nil || cmd.Process.Pid <= 0 {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}

	ws := &pty.Winsize{Rows: 24, Cols: 120}
	var inFile *os.File
	if f, ok := in.(*os.File); ok && isTerminal(f) {
		inFile = f
		if w, h, ok := termSizeChecked(f); ok {
			ws = &pty.Winsize{Rows: clampWinsizeDim(h), Cols: clampWinsizeDim(w)}
		}
	}
	filter.SetCols(int(ws.Cols))

	var cr cancelreader.CancelReader
	if in != nil {
		if !tokenLoginInputInterruptible(in) {
			return fmt.Errorf("login input reader %T is not cancellable", in)
		}
		var err error
		cr, err = openTokenLoginReader(in)
		if err != nil {
			return fmt.Errorf("open login input reader: %w", err)
		}
	}

	ptmx, err := pty.StartWithSize(cmd, ws)
	if err != nil {
		if cr != nil {
			_ = cr.Close()
		}
		return fmt.Errorf("start pty for %s: %w", argv[0], err)
	}
	pgid := 0
	if cmd.Process != nil && cmd.Process.Pid > 0 {
		pgid = cmd.Process.Pid
		defer func() { _ = syscall.Kill(-pgid, syscall.SIGKILL) }()
	}
	defer func() { _ = ptmx.Close() }()

	if inFile != nil {
		if restore, err := makeRaw(inFile); err == nil {
			defer restore()
		}
		stopResize := forwardPTYResize(inFile, ptmx, filter)
		defer stopResize()
	}

	stopInput := startPTYInput(in, cr, ptmx)
	defer stopInput()

	doneOut := make(chan struct{})
	go pumpPTYOutput(ptmx, filter, doneOut)

	waitErr := cmd.Wait()
	if pgid > 0 {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}
	// Drain any remaining bytes buffered in the PTY before closing ptmx.
	// If a background child kept the slave PTY open, closing unblocks Read.
	select {
	case <-doneOut:
	case <-time.After(500 * time.Millisecond):
		_ = ptmx.Close()
		<-doneOut
	}
	stopInput()
	if waitErr != nil {
		return fmt.Errorf("wait %s: %w", argv[0], waitErr)
	}
	return nil
}

func tokenLoginInputInterruptible(in io.Reader) bool {
	switch in.(type) {
	case *os.File, *bytes.Reader, *bytes.Buffer, *strings.Reader:
		return true
	default:
		return false
	}
}

func clampWinsizeDim(v int) uint16 {
	if v <= 0 {
		return 0
	}
	if v >= math.MaxUint16 {
		return math.MaxUint16
	}
	return uint16(v)
}

func forwardPTYResize(tty, ptmx *os.File, filter *TokenStreamFilter) func() {
	resizes, stopWatch := watchResize(tty)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-resizes:
				_ = pty.InheritSize(tty, ptmx)
				if w, _, ok := termSizeChecked(tty); ok {
					filter.SetCols(w)
				}
			case <-done:
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			stopWatch()
			close(done)
			wg.Wait()
		})
	}
}

func startPTYInput(in io.Reader, cr cancelreader.CancelReader, ptmx *os.File) func() {
	if cr == nil {
		return func() {}
	}
	done := make(chan struct{})
	go copyCancelReader(cr, ptmx, done)
	var once sync.Once
	return func() {
		once.Do(func() { stopCancelReader(in, cr, done) })
	}
}

func copyCancelReader(cr cancelreader.CancelReader, dst io.Writer, done chan<- struct{}) {
	defer close(done)
	buf := make([]byte, 4096)
	for {
		n, rerr := cr.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

// stopCancelReader cancels cr and waits for its Read goroutine to exit before
// closing cr; closing cancelreader while Read is in flight can lose the epoll
// wakeup on Linux and block indefinitely.
func stopCancelReader(in io.Reader, cr cancelreader.CancelReader, done <-chan struct{}) {
	if cr.Cancel() {
		select {
		case <-done:
			_ = cr.Close()
		case <-time.After(attachReleaseWait):
			holdStuckInput(in, cr, done, keyread.ErrReadGoesOn)
		}
		return
	}
	select {
	case <-done:
		_ = cr.Close()
	default:
		holdStuckInput(in, cr, done, keyread.ErrCannotCancel)
	}
}

func holdStuckInput(in io.Reader, cr cancelreader.CancelReader, done <-chan struct{}, cause error) {
	if f, ok := in.(*os.File); ok {
		keyread.HoldStuck(f, cr.Close, done, cause)
	}
}

func pumpPTYOutput(ptmx *os.File, filter *TokenStreamFilter, done chan<- struct{}) {
	defer close(done)
	stopFlush := make(chan struct{})
	var flushWG sync.WaitGroup
	flushWG.Add(1)
	go func() {
		defer flushWG.Done()
		t := time.NewTicker(25 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				filter.FlushIdle(tokenIdleFlushDelay)
			case <-stopFlush:
				return
			}
		}
	}()
	defer func() {
		close(stopFlush)
		flushWG.Wait()
	}()

	buf := make([]byte, 4096)
	total := 0
	for {
		n, err := ptmx.Read(buf)
		if n > 0 {
			remain := maxTokenLoginOutput - total
			if remain > 0 {
				chunk := buf[:min(n, remain)]
				_, _ = filter.Write(chunk)
				total += len(chunk)
			}
		}
		if err != nil {
			return
		}
	}
}
