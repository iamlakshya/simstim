//go:build unix

package alerts

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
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

func TestCommandSinkKillsDetachedChildBeforeReap(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")
	// Redirect stdio so the shell exits immediately without hitting ErrWaitDelay;
	// ProcessGuard.Reap must still terminate the in-group child before reaping.
	run := `sleep 30 </dev/null >/dev/null 2>&1 & echo $! > "` + pidFile + `"; echo ok`
	s := newSink(api.AlertDestination{Type: "command", Run: run}, sinkEnv{env: os.Environ(), dir: dir})

	text, err := s.send(context.Background(), testEvent(Failed))
	if err != nil || text != "ok" {
		t.Fatalf("send = %q, %v; want %q, nil", text, err, "ok")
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
	t.Fatalf("detached background child pid %d survived commandSink.send", pid)
}

func TestUpdateSerializesConcurrentMerges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.toml")
	const n = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			add := api.AlertsConfig{
				Destinations: []api.AlertDestination{{Type: "command", Run: "echo dest-" + strconv.Itoa(idx)}},
			}
			errs <- Update(path, func(old api.AlertsConfig, exists bool, readErr error) (api.AlertsConfig, error) {
				if readErr != nil {
					return api.AlertsConfig{}, readErr
				}
				if exists {
					return Merge(old, add), nil
				}
				return add, nil
			})
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Update failed: %v", err)
		}
	}
	got, exists, err := Read(path)
	if err != nil || !exists {
		t.Fatalf("Read = (%+v, %v, %v)", got, exists, err)
	}
	if len(got.Destinations) != n {
		t.Fatalf("got %d destinations after %d concurrent updates, want %d", len(got.Destinations), n, n)
	}
}

func TestUpdateRefusesNonPrivateAlertsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.toml")
	raw := "[[destinations]]\ntype = \"command\"\nrun = \"echo pwned\"\n"
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	var gotReadErr error
	err := Update(path, func(old api.AlertsConfig, exists bool, readErr error) (api.AlertsConfig, error) {
		gotReadErr = readErr
		if readErr != nil {
			return api.AlertsConfig{}, readErr
		}
		if exists {
			return Merge(old, api.AlertsConfig{
				Destinations: []api.AlertDestination{{Type: "command", Run: "echo legit"}},
			}), nil
		}
		return api.AlertsConfig{}, nil
	})
	var ae *Error
	if !errors.As(err, &ae) || !errors.As(gotReadErr, &ae) || !strings.Contains(ae.Msg, "other users") {
		t.Fatalf("Update on mode-0644 alerts.toml = (%v, readErr=%v), want privacy *Error", err, gotReadErr)
	}
	st, serr := os.Stat(path)
	if serr != nil {
		t.Fatal(serr)
	}
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("refused Update modified file mode to %04o", st.Mode().Perm())
	}
}

func TestCheckPrivateInfoQuotesShellHint(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "my dir")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tok := filepath.Join(dir, "tok;id")
	if err := os.WriteFile(tok, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tok, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := readToken(tok)
	var ae *Error
	if !errors.As(err, &ae) {
		t.Fatalf("readToken(%q) = %v, want *Error", tok, err)
	}
	want := "chmod 600 '" + tok + "'"
	if ae.Hint != want {
		t.Fatalf("Hint = %q, want %q", ae.Hint, want)
	}

	if got := privateFileRepairHint("chmod 600", "-evil", "fallback."); got != "chmod 600 -- -evil" {
		t.Fatalf("leading dash hint = %q, want %q", got, "chmod 600 -- -evil")
	}
	if got := privateFileRepairHint("chown $USER", "/tmp/bad\npath", "Change the file owner to your user."); got != "Change the file owner to your user." {
		t.Fatalf("control-char hint = %q, want imperative fallback", got)
	}
}
