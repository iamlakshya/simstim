//go:build unix

package sshserve

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/client/sshconfig"
)

const (
	blockingStdioEnv  = "SSHSERVE_TEST_BLOCKING_STDIO"
	blockingStdioMode = "SSHSERVE_TEST_BLOCKING_MODE"
)

func TestServeStdioInheritedBlockingStdinHelper(t *testing.T) {
	if os.Getenv(blockingStdioEnv) != "1" {
		return
	}
	mode := os.Getenv(blockingStdioMode)
	key, err := sshconfig.EnsureHostKey(t.TempDir())
	if err != nil {
		t.Fatalf("EnsureHostKey: %v", err)
	}

	old := handshakeTimeout
	defer func() { handshakeTimeout = old }()

	ctx := context.Background()
	var cancel context.CancelFunc
	out := os.Stdout
	switch mode {
	case "timeout", "socketpair-timeout":
		handshakeTimeout = 100 * time.Millisecond
	case "cancel", "nonblocking-cancel":
		handshakeTimeout = 10 * time.Second
		ctx, cancel = context.WithCancel(context.Background())
		defer cancel()
		time.AfterFunc(80*time.Millisecond, cancel)
	case "out-error":
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Close()
		_ = w.Close()
		out = w
	default:
		t.Fatalf("unknown mode %q", mode)
	}

	err = ServeStdio(ctx, os.Stdin, out, key, &fakeBackend{})
	switch mode {
	case "timeout", "socketpair-timeout":
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("ServeStdio(%s) = %v, want context.DeadlineExceeded", mode, err)
		}
	case "cancel", "nonblocking-cancel":
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ServeStdio(%s) = %v, want context.Canceled", mode, err)
		}
	case "out-error":
		if err == nil {
			t.Fatalf("ServeStdio(%s) = nil, want error for closed out", mode)
		}
	}
	if _, statErr := os.Stdin.Stat(); statErr != nil {
		t.Fatalf("ServeStdio(%s) closed process os.Stdin: %v", mode, statErr)
	}
	if _, statErr := os.Stdout.Stat(); statErr != nil {
		t.Fatalf("ServeStdio(%s) closed process os.Stdout: %v", mode, statErr)
	}
}

func TestServeStdioInheritedBlockingStdin(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	runSubprocess := func(t *testing.T, mode string, useSocketpair, keepNonblock bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestServeStdioInheritedBlockingStdinHelper$", "-test.v")
		cmd.Env = append(os.Environ(), blockingStdioEnv+"=1", blockingStdioMode+"="+mode)

		var errBuf strings.Builder
		cmd.Stderr = &errBuf

		if useSocketpair {
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("Socketpair: %v", err)
			}
			// Keep parent end open and silent; pass child end in blocking mode as both stdin and stdout.
			parentEnd := os.NewFile(uintptr(fds[0]), "parent-sock")
			childEnd := os.NewFile(uintptr(fds[1]), "child-sock")
			defer parentEnd.Close()
			defer childEnd.Close()
			cmd.Stdin = childEnd
			cmd.Stdout = childEnd
		} else {
			// os/exec passes the read end of a raw pipe directly to fd 0.
			rPipe, wPipe, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer rPipe.Close()
			defer wPipe.Close()
			if !keepNonblock {
				// Put child's read end in blocking mode to mimic OpenSSH ProxyCommand pipes.
				if err := unix.SetNonblock(int(rPipe.Fd()), false); err != nil {
					t.Fatalf("SetNonblock(false): %v", err)
				}
			}
			outR, outW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer outR.Close()
			defer outW.Close()
			if !keepNonblock {
				if err := unix.SetNonblock(int(outW.Fd()), false); err != nil {
					t.Fatalf("SetNonblock(false) out: %v", err)
				}
			}
			cmd.Stdin = rPipe
			cmd.Stdout = outW
		}

		if err := cmd.Run(); err != nil {
			if ctx.Err() != nil {
				t.Fatalf("subprocess %s hung past 3s on inherited blocking stdin (stderr=%s)", mode, errBuf.String())
			}
			t.Fatalf("subprocess %s failed: %v (stderr=%s)", mode, err, errBuf.String())
		}
	}

	t.Run("pipe handshake timeout", func(t *testing.T) {
		runSubprocess(t, "timeout", false, false)
	})
	t.Run("pipe context cancel", func(t *testing.T) {
		runSubprocess(t, "cancel", false, false)
	})
	t.Run("nonblocking pipe context cancel preserves process stdio", func(t *testing.T) {
		runSubprocess(t, "nonblocking-cancel", false, true)
	})
	t.Run("out prep failure preserves process stdin", func(t *testing.T) {
		runSubprocess(t, "out-error", false, false)
	})
	t.Run("socketpair handshake timeout", func(t *testing.T) {
		runSubprocess(t, "socketpair-timeout", true, false)
	})
}
