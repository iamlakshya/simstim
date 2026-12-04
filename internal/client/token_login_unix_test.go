//go:build unix

package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/muesli/cancelreader"

	"github.com/iamlakshya/simstim/internal/pty"
)

func TestRunTokenLoginRealTTYInputCancelsCleanly(t *testing.T) {
	tok := "sk-ant-oat01-RealTTYInputCancelTest_0123456789abcdefghijkl"
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-claude")
	body := `#!/bin/sh
printf 'Opening browser...\r\n'
printf '%s\r\n' '` + tok + `'
`
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}

	// Open a real outer PTY pair and pass its slave TTY as stdin with no input
	// ever typed, verifying RunTokenLogin cancels the TTY reader and returns
	// promptly when the child exits.
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatalf("pty.Open: %v", err)
	}
	defer func() {
		_ = slave.Close()
		_ = master.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out bytes.Buffer
	got, err := RunTokenLogin(ctx, []string{script}, "sk-ant-oat01-", slave, &out)
	if err != nil {
		t.Fatalf("RunTokenLogin with real TTY stdin: %v", err)
	}
	if string(got) != tok {
		t.Fatalf("captured = %q, want %q", string(got), tok)
	}
	if strings.Contains(out.String(), "RealTTYInputCancelTest") {
		t.Fatalf("real TTY output leaked token:\n%s", out.String())
	}
}

func TestRunTokenLoginPropagatesInputReaderError(t *testing.T) {
	oldOpen := openTokenLoginReader
	sentinel := errors.New("boom cancelreader")
	openTokenLoginReader = func(io.Reader) (cancelreader.CancelReader, error) {
		return nil, sentinel
	}
	t.Cleanup(func() { openTokenLoginReader = oldOpen })

	err := runTokenLoginPlatform(context.Background(), []string{"/bin/true"}, strings.NewReader("x"), NewTokenStreamFilter("sk-", io.Discard))
	if !errors.Is(err, sentinel) {
		t.Fatalf("runTokenLoginPlatform err = %v, want wrapping %v", err, sentinel)
	}
}

func TestRunTokenLoginKillsProcessGroupDescendants(t *testing.T) {
	waitPIDFile := func(t *testing.T, pidPath string) int {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			b, err := os.ReadFile(pidPath)
			if err == nil {
				s := strings.TrimSpace(string(b))
				if pid, perr := strconv.Atoi(s); perr == nil && pid > 0 {
					return pid
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for child pid file %s", pidPath)
		return 0
	}
	assertDead := func(t *testing.T, pid int) {
		t.Helper()
		t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("descendant pid %d still alive after RunTokenLogin returned", pid)
	}

	t.Run("kill_group_guards_invalid_and_esrch", func(t *testing.T) {
		for _, bad := range []int{-1, 0, 1, syscall.Getpgrp()} {
			if err := killTokenLoginGroup(bad); !errors.Is(err, os.ErrProcessDone) {
				t.Fatalf("killTokenLoginGroup(%d) = %v, want os.ErrProcessDone", bad, err)
			}
		}
		gone := exec.Command("/bin/sh", "-c", "exit 0")
		gone.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := gone.Run(); err != nil {
			t.Fatalf("gone.Run: %v", err)
		}
		if err := killTokenLoginGroup(gone.Process.Pid); !errors.Is(err, os.ErrProcessDone) {
			t.Fatalf("killTokenLoginGroup(exited pgid) = %v, want os.ErrProcessDone", err)
		}
	})

	t.Run("cancelled", func(t *testing.T) {
		dir := t.TempDir()
		pidPath := filepath.Join(dir, "child.pid")
		script := filepath.Join(dir, "login.sh")
		body := "#!/bin/sh\ntrap '' HUP\nsleep 30 </dev/null >/dev/null 2>&1 &\nprintf '%s\\n' \"$!\" > " + pidPath + ".tmp\nmv " + pidPath + ".tmp " + pidPath + "\nsleep 30\n"
		if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := RunTokenLogin(ctx, []string{script}, "sk-ant-oat01-", nil, io.Discard)
			done <- err
		}()
		childPID := waitPIDFile(t, pidPath)
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("RunTokenLogin(cancelled) err = %v, want context.Canceled", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("RunTokenLogin did not return after cancel")
		}
		assertDead(t, childPID)
	})

	t.Run("normal_exit", func(t *testing.T) {
		tok := "sk-ant-oat01-DescendantCleanupOnExit_0123456789abcdefghijkl"
		dir := t.TempDir()
		pidPath := filepath.Join(dir, "child.pid")
		script := filepath.Join(dir, "login.sh")
		body := "#!/bin/sh\ntrap '' HUP\nsleep 30 </dev/null >/dev/null 2>&1 &\nprintf '%s\\n' \"$!\" > " + pidPath + ".tmp\nmv " + pidPath + ".tmp " + pidPath + "\nprintf '%s\\r\\n' '" + tok + "'\n"
		if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		got, err := RunTokenLogin(ctx, []string{script}, "sk-ant-oat01-", nil, io.Discard)
		if err != nil {
			t.Fatalf("RunTokenLogin: %v", err)
		}
		if string(got) != tok {
			t.Fatalf("captured = %q, want %q", string(got), tok)
		}
		childPID := waitPIDFile(t, pidPath)
		assertDead(t, childPID)
	})
}

func TestRunTokenLoginRejectsNonCancellableInput(t *testing.T) {
	pr, pw := io.Pipe()
	defer func() {
		_ = pw.Close()
		_ = pr.Close()
	}()
	err := runTokenLoginPlatform(context.Background(), []string{"/bin/true"}, pr, NewTokenStreamFilter("sk-", io.Discard))
	if err == nil || !strings.Contains(err.Error(), "not cancellable") {
		t.Fatalf("runTokenLoginPlatform(io.PipeReader) = %v, want not cancellable error", err)
	}
}
