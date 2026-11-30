//go:build unix

package client

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/muesli/cancelreader"
	"golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/keyread"
	"github.com/iamlakshya/simstim/internal/pty"
)

func runTokenLoginPlatform(ctx context.Context, argv []string, in io.Reader, filter *TokenStreamFilter) error {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.WaitDelay = 2 * time.Second

	ws := &pty.Winsize{Rows: 24, Cols: 120}
	var inFile *os.File
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		inFile = f
		if w, h, err := term.GetSize(int(f.Fd())); err == nil && w > 0 && h > 0 {
			ws = &pty.Winsize{Rows: uint16(min(h, 65535)), Cols: uint16(min(w, 65535))}
		}
	}
	filter.SetCols(int(ws.Cols))

	ptmx, err := pty.StartWithSize(cmd, ws)
	if err != nil {
		return fmt.Errorf("start pty for %s: %w", argv[0], err)
	}
	defer func() { _ = ptmx.Close() }()

	if inFile != nil {
		if oldState, err := term.MakeRaw(int(inFile.Fd())); err == nil {
			defer func() { _ = term.Restore(int(inFile.Fd()), oldState) }()
		}
		stopResize := forwardPTYResize(inFile, ptmx, filter)
		defer stopResize()
	}

	stopInput := startPTYInput(in, ptmx)
	defer stopInput()

	doneOut := make(chan struct{})
	go pumpPTYOutput(ptmx, filter, doneOut)

	waitErr := cmd.Wait()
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

func forwardPTYResize(tty, ptmx *os.File, filter *TokenStreamFilter) func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ch:
				_ = pty.InheritSize(tty, ptmx)
				if w, _, err := term.GetSize(int(tty.Fd())); err == nil && w > 0 {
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
			signal.Stop(ch)
			close(done)
			wg.Wait()
		})
	}
}

func startPTYInput(in io.Reader, ptmx *os.File) func() {
	if in == nil {
		return func() {}
	}
	cr, err := cancelreader.NewReader(in)
	if err != nil {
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
