package sdk_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/sdk"
)

func TestOpenUnreadStderrPipeDoesNotHangClose(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test helper")
	}
	// Do not call t.Parallel(): writing 0o700 scripts while another parallel
	// test forks can inherit the write descriptor and trigger ETXTBSY (go#22315).
	stub := filepath.Join(t.TempDir(), "stderr-child.sh")
	script := "#!/bin/sh\necho 'diagnostic line on stderr' >&2\ncat >/dev/null\n"
	if err := os.WriteFile(stub, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	errR, errW := io.Pipe()
	defer errR.Close()
	defer errW.Close()

	cl, err := sdk.Open(context.Background(), sdk.Options{
		Binary: stub,
		Stderr: errW,
	})
	if err != nil {
		t.Fatalf("sdk.Open: %v", err)
	}

	// Give the child a moment to write its stderr line into the unread pipe.
	time.Sleep(50 * time.Millisecond)

	start := time.Now()
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- cl.Close()
	}()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("Close took %v with unread Options.Stderr pipe, want prompt bounded shutdown", elapsed)
		}
	case <-time.After(4 * time.Second):
		_ = errR.Close()
		t.Fatal("Close hung indefinitely behind unread Options.Stderr pipe")
	}

	t.Run("large_stderr_does_not_block_child_and_close_stderr_joins", func(t *testing.T) {
		burstStub := filepath.Join(t.TempDir(), "stderr-burst.sh")
		burstScript := "#!/bin/sh\nread line\nhead -c 131072 /dev/zero | tr '\\0' 'e' >&2\nprintf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"v\":1,\"api_level\":1,\"api_compatible\":1}}\\n'\n"
		if err := os.WriteFile(burstStub, []byte(burstScript), 0o700); err != nil {
			t.Fatal(err)
		}

		pR, pW := io.Pipe()
		defer pR.Close()
		defer pW.Close()

		var closeHookCalls atomic.Int32
		burstCl, err := sdk.Open(context.Background(), sdk.Options{
			Binary: burstStub,
			Stderr: pW,
			CloseStderr: func() error {
				closeHookCalls.Add(1)
				return pW.Close()
			},
		})
		if err != nil {
			t.Fatalf("sdk.Open: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := burstCl.Discover(ctx); err != nil {
			_ = burstCl.Close()
			t.Fatalf("Discover failed (child likely blocked writing 128 KiB stderr): %v", err)
		}
		if err := burstCl.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got := closeHookCalls.Load(); got != 1 {
			t.Fatalf("CloseStderr calls = %d, want 1", got)
		}
	})

	t.Run("grandchild_stderr_does_not_poison_caller_writer_deadline", func(t *testing.T) {
		dstR, dstW, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		defer dstR.Close()
		defer dstW.Close()

		gcCl, err := sdk.Open(context.Background(), sdk.Options{
			Binary: "/bin/sh",
			Args:   []string{"-c", "sleep 30 >&2 & exit 0", "--"},
			Stderr: dstW,
		})
		if err != nil {
			t.Fatalf("sdk.Open: %v", err)
		}
		_ = gcCl.Close()

		if _, err := io.WriteString(dstW, "still-usable\n"); err != nil {
			t.Fatalf("caller stderr pipe poisoned after Client.Close: %v", err)
		}
		buf := make([]byte, len("still-usable\n"))
		if _, err := io.ReadFull(dstR, buf); err != nil {
			t.Fatalf("read caller stderr pipe: %v", err)
		}
		if string(buf) != "still-usable\n" {
			t.Fatalf("caller stderr pipe read %q, want %q", string(buf), "still-usable\n")
		}
	})

	t.Run("full_unread_os_pipe_without_close_stderr_keeps_caller_pipe_usable", func(t *testing.T) {
		burstStub := filepath.Join(t.TempDir(), "stderr-ospipe-burst.sh")
		burstScript := "#!/bin/sh\nread line\nhead -c 262144 /dev/zero | tr '\\0' 'e' >&2\nprintf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"v\":1,\"api_level\":1,\"api_compatible\":1}}\\n'\n"
		if err := os.WriteFile(burstStub, []byte(burstScript), 0o700); err != nil {
			t.Fatal(err)
		}

		dstR, dstW, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		defer dstR.Close()
		defer dstW.Close()

		clPipe, err := sdk.Open(context.Background(), sdk.Options{
			Binary: burstStub,
			Stderr: dstW,
		})
		if err != nil {
			t.Fatalf("sdk.Open: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := clPipe.Discover(ctx); err != nil {
			_ = clPipe.Close()
			t.Fatalf("Discover failed behind full unread os.Pipe stderr: %v", err)
		}
		if err := clPipe.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		// Drain buffered stderr concurrently while writing a marker on caller's
		// original dstW to verify it remains open and unpoisoned.
		const marker = "\nstill-open\n"
		writeErr := make(chan error, 1)
		go func() {
			_, werr := io.WriteString(dstW, marker)
			writeErr <- werr
		}()
		var got bytes.Buffer
		buf := make([]byte, 32<<10)
		for !bytes.HasSuffix(got.Bytes(), []byte(marker)) {
			n, rerr := dstR.Read(buf)
			if n > 0 {
				got.Write(buf[:n])
			}
			if rerr != nil {
				t.Fatalf("read caller os.Pipe after Close: %v", rerr)
			}
		}
		if werr := <-writeErr; werr != nil {
			t.Fatalf("caller os.Pipe unusable after full-pipe Close: %v", werr)
		}
	})
}

func TestOpenReplaceEnvNilStartsWithEmptyEnvironment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test helper")
	}
	const leakVar = "SDK_REPLACE_ENV_LEAK_TEST"
	t.Setenv(leakVar, "parent-secret-value")

	outFile := filepath.Join(t.TempDir(), "child.env")
	stub := filepath.Join(t.TempDir(), "dump-env.sh")
	script := "#!/bin/sh\n/usr/bin/env > " + outFile + " 2>/dev/null || env > " + outFile + "\n"
	if err := os.WriteFile(stub, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	cl, err := sdk.Open(context.Background(), sdk.Options{
		Binary:     stub,
		ReplaceEnv: true,
		Env:        nil,
	})
	if err != nil {
		t.Fatalf("sdk.Open: %v", err)
	}
	_ = cl.Close()

	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read child env dump: %v", err)
	}
	if strings.Contains(string(raw), leakVar) || strings.Contains(string(raw), "parent-secret-value") {
		t.Fatalf("ReplaceEnv:true with Env:nil leaked parent environment:\n%s", string(raw))
	}
}
