//go:build unix

package sshserve

import (
	"context"
	"errors"
	"io"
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

func dupBlockingFile(t *testing.T, orig *os.File, name string) *os.File {
	t.Helper()
	rawFD, err := unix.FcntlInt(orig.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("F_DUPFD_CLOEXEC %s: %v", name, err)
	}
	if err := unix.SetNonblock(rawFD, false); err != nil {
		_ = unix.Close(rawFD)
		t.Fatalf("SetNonblock(false) %s: %v", name, err)
	}
	if err := orig.Close(); err != nil {
		_ = unix.Close(rawFD)
		t.Fatalf("close original %s: %v", name, err)
	}
	return os.NewFile(uintptr(rawFD), name)
}

func TestServeStdioClosesPromotedNonStdioStreams(t *testing.T) {
	key, err := sshconfig.EnsureHostKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("cancel closes original blocking pipes and delivers peer EOF", func(t *testing.T) {
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer inW.Close()
		blockingIn := dupBlockingFile(t, inR, "blocking-in")
		defer blockingIn.Close()

		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer outR.Close()
		blockingOut := dupBlockingFile(t, outW, "blocking-out")
		defer blockingOut.Close()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err = ServeStdio(ctx, blockingIn, blockingOut, key, &fakeBackend{})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ServeStdio(cancelled) = %v, want context.Canceled", err)
		}
		if _, statErr := blockingIn.Stat(); !errors.Is(statErr, os.ErrClosed) {
			t.Fatalf("original blocking input Stat = %v, want os.ErrClosed", statErr)
		}
		if _, statErr := blockingOut.Stat(); !errors.Is(statErr, os.ErrClosed) {
			t.Fatalf("original blocking output Stat = %v, want os.ErrClosed", statErr)
		}
		// With both the promoted duplicate and original output writer closed,
		// draining the peer's read end reaches EOF immediately.
		if _, err := io.ReadAll(outR); err != nil {
			t.Fatalf("peer read after ServeStdio return = %v, want EOF", err)
		}
	})

	t.Run("out preparation failure closes original blocking input pipe", func(t *testing.T) {
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer inW.Close()
		blockingIn := dupBlockingFile(t, inR, "blocking-in-out-err")
		defer blockingIn.Close()

		closedR, closedW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_ = closedR.Close()
		_ = closedW.Close()

		if err := ServeStdio(t.Context(), blockingIn, closedW, key, &fakeBackend{}); err == nil {
			t.Fatal("ServeStdio with closed out = nil, want error")
		}
		if _, statErr := blockingIn.Stat(); !errors.Is(statErr, os.ErrClosed) {
			t.Fatalf("original blocking input Stat after out failure = %v, want os.ErrClosed", statErr)
		}
	})

	t.Run("same blocking socket for input and output closes once cleanly", func(t *testing.T) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatalf("Socketpair: %v", err)
		}
		peer := os.NewFile(uintptr(fds[0]), "peer-sock")
		defer peer.Close()
		sock := os.NewFile(uintptr(fds[1]), "srv-sock")
		defer sock.Close()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := ServeStdio(ctx, sock, sock, key, &fakeBackend{}); !errors.Is(err, context.Canceled) {
			t.Fatalf("ServeStdio(sock, sock) = %v, want context.Canceled", err)
		}
		if _, statErr := sock.Stat(); !errors.Is(statErr, os.ErrClosed) {
			t.Fatalf("original blocking socket Stat = %v, want os.ErrClosed", statErr)
		}
		if _, err := io.ReadAll(peer); err != nil {
			t.Fatalf("peer socket read after ServeStdio return = %v, want EOF", err)
		}
	})
}
