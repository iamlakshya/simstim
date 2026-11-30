//go:build unix

package client

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/muesli/cancelreader"

	"github.com/iamlakshya/simstim/internal/keyread"
	"github.com/iamlakshya/simstim/internal/pty"
	"github.com/iamlakshya/simstim/internal/supply"
)

func TestCheckLaptopTerminalOnPTY(t *testing.T) {
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatalf("pty.Open: %v", err)
	}
	defer ptmx.Close()
	defer tty.Close()

	// Simulate a terminal answering XTVERSION + DA1 when queried, with a strict read deadline.
	replied := make(chan struct{})
	go func() {
		defer close(replied)
		_ = ptmx.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 64)
		n, rerr := ptmx.Read(buf)
		if rerr == nil && strings.Contains(string(buf[:n]), "\x1b[>0q") {
			_, _ = ptmx.Write([]byte("\x1bP>|ghostty 1.0.0\x1b\\\x1b[?62;22c"))
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var warn bytes.Buffer
	advs := []supply.Advisory{{
		ID:       "CVE-2024-56803",
		Kind:     supply.KindLaptopTerminal,
		Name:     "ghostty",
		Before:   "1.0.1",
		Severity: "high",
	}}
	matches := CheckLaptopTerminal(ctx, tty, tty, &warn, advs)
	select {
	case <-replied:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for fake terminal reply")
	}
	if len(matches) != 1 || matches[0].ID != "CVE-2024-56803" {
		t.Fatalf("CheckLaptopTerminal matches = %+v, want CVE-2024-56803", matches)
	}
	if !strings.Contains(warn.String(), "ghostty 1.0.0") || !strings.Contains(warn.String(), "CVE-2024-56803") {
		t.Fatalf("warning = %q, want ghostty 1.0.0 and CVE-2024-56803", warn.String())
	}
}

type stuckProbeCancelReader struct {
	started chan struct{}
	release chan struct{}
	closed  atomic.Bool
}

func (s *stuckProbeCancelReader) Read([]byte) (int, error) {
	select {
	case <-s.started:
	default:
		close(s.started)
	}
	<-s.release
	return 0, io.EOF
}

func (s *stuckProbeCancelReader) Cancel() bool { return false }

func (s *stuckProbeCancelReader) Close() error {
	s.closed.Store(true)
	return nil
}

func TestCheckLaptopTerminalHoldsStuckReaderWithoutClosingUnderRead(t *testing.T) {
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatalf("pty.Open: %v", err)
	}
	defer ptmx.Close()
	defer tty.Close()

	fake := &stuckProbeCancelReader{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	origNew := newTerminalProbeReader
	newTerminalProbeReader = func(*os.File) (cancelreader.CancelReader, error) { return fake, nil }
	t.Cleanup(func() { newTerminalProbeReader = origNew })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	advs := []supply.Advisory{{
		ID:       "CVE-2024-56803",
		Kind:     supply.KindLaptopTerminal,
		Name:     "ghostty",
		Before:   "1.0.1",
		Severity: "high",
	}}

	_ = CheckLaptopTerminal(ctx, tty, tty, io.Discard, advs)
	<-fake.started
	if fake.closed.Load() {
		t.Fatal("cancelreader.Close called while Read was still blocked")
	}
	if err := keyread.CheckStuck(tty); err == nil {
		t.Fatal("expected keyread.CheckStuck(tty) to report the uncancelled probe reader")
	}

	// Releasing the stuck read closes the reader and clears HoldStuck.
	close(fake.release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if keyread.CheckStuck(tty) == nil && fake.closed.Load() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("stuck reader did not release cleanly: closed=%v stuckErr=%v", fake.closed.Load(), keyread.CheckStuck(tty))
}
