//go:build unix

package alerts

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestReadTokenRejectsMode0600FIFOWithoutBlocking(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "token.fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readToken(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		var ae *Error
		if !errors.As(err, &ae) || !strings.Contains(ae.Msg, "regular file") {
			t.Fatalf("readToken(fifo) = %v, want *Error rejecting non-regular file", err)
		}
	case <-time.After(500 * time.Millisecond):
		// Unblock any hung reader so the test goroutine can exit.
		if w, err := os.OpenFile(fifo, os.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
			_ = w.Close()
		}
		t.Fatal("readToken hung on mode-0600 FIFO")
	}
}

func TestCommandSinkKillsOrphanedChildrenOnErrWaitDelay(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")
	run := `sleep 30 & echo $! > "` + pidFile + `"; echo sent`
	s := newSink(api.AlertDestination{Type: "command", Run: run}, sinkEnv{env: os.Environ(), dir: dir})

	text, err := s.send(context.Background(), testEvent(Failed))
	if err != nil || text != "sent" {
		t.Fatalf("send = %q, %v; want %q, nil", text, err, "sent")
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read child pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 1 {
		t.Fatalf("invalid child pid %q: %v", raw, err)
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("background child pid %d is still alive after commandSink.send returned", pid)
}
