//go:build unix

package mcp_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/engine"
	internalmcp "github.com/iamlakshya/simstim/internal/mcp"
)

const (
	mcpStdioTestEnv  = "MCP_TEST_PROCESS_STDIO"
	mcpStdioTestMode = "MCP_TEST_PROCESS_STDIO_MODE"
)

func TestServeProcessStdioHelper(t *testing.T) {
	if os.Getenv(mcpStdioTestEnv) != "1" {
		return
	}
	mode := os.Getenv(mcpStdioTestMode)
	srv := internalmcp.New(engine.New(engine.Deps{Store: newTestStore(t)}), "0.2.0-test")

	var cancelDelay time.Duration
	switch mode {
	case "idle_stdin", "socketpair_idle":
		cancelDelay = 80 * time.Millisecond
	case "blocked_stdout":
		cancelDelay = 250 * time.Millisecond
	default:
		t.Fatalf("unknown mode %q", mode)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cancelCh := make(chan time.Time, 1)
	time.AfterFunc(cancelDelay, func() {
		cancelCh <- time.Now()
		cancel()
	})

	if err := srv.Serve(ctx, os.Stdin, os.Stdout); err != nil {
		t.Fatalf("Serve(%s) returned error: %v", mode, err)
	}
	if cancelAt := <-cancelCh; time.Since(cancelAt) > 2*time.Second {
		t.Fatalf("Serve(%s) took %s after cancel, want < 2s", mode, time.Since(cancelAt))
	}

	// Process stdio descriptors themselves must stay open (only our dup was closed).
	if _, err := os.Stdin.Stat(); err != nil {
		t.Fatalf("os.Stdin closed unexpectedly: %v", err)
	}
	if _, err := os.Stdout.Stat(); err != nil {
		t.Fatalf("os.Stdout closed unexpectedly: %v", err)
	}

	// Confirm neither reader nor writer goroutine remains stuck in os.(*File) I/O.
	deadline := time.Now().Add(time.Second)
	for {
		buf := make([]byte, 1<<20)
		stacks := string(buf[:runtime.Stack(buf, true)])
		stuckRead := strings.Contains(stacks, "internal/mcp.(*interruptibleReadCloser).Read")
		stuckWrite := strings.Contains(stacks, "internal/mcp.(*jsonSafeWriteCloser).Write")
		if !stuckRead && !stuckWrite {
			_, _ = fmt.Fprintln(os.Stderr, "SERVE_DONE")
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine still blocked in stdio I/O after Serve returned (read=%v write=%v):\n%s", stuckRead, stuckWrite, stacks)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestServeProcessStdioInterruptsBlockedPipesOnCancel(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("idle_stdin_pipe_cancel", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer inR.Close()
		defer inW.Close()
		if err := unix.SetNonblock(int(inR.Fd()), false); err != nil {
			t.Fatalf("SetNonblock(stdin, false): %v", err)
		}

		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer outR.Close()
		defer outW.Close()
		if err := unix.SetNonblock(int(outW.Fd()), false); err != nil {
			t.Fatalf("SetNonblock(stdout, false): %v", err)
		}

		var errBuf strings.Builder
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestServeProcessStdioHelper$")
		cmd.Env = append(os.Environ(), mcpStdioTestEnv+"=1", mcpStdioTestMode+"=idle_stdin")
		cmd.Stdin = inR
		cmd.Stdout = outW
		cmd.Stderr = &errBuf

		if err := cmd.Run(); err != nil {
			t.Fatalf("idle_stdin subprocess failed: %v\nstderr:\n%s", err, errBuf.String())
		}
	})

	t.Run("blocked_stdout_pipe_cancel", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer inR.Close()
		defer inW.Close()
		if err := unix.SetNonblock(int(inR.Fd()), false); err != nil {
			t.Fatalf("SetNonblock(stdin, false): %v", err)
		}

		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer outR.Close()
		defer outW.Close()
		if err := unix.SetNonblock(int(outW.Fd()), false); err != nil {
			t.Fatalf("SetNonblock(stdout, false): %v", err)
		}

		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestServeProcessStdioHelper$")
		cmd.Env = append(os.Environ(), mcpStdioTestEnv+"=1", mcpStdioTestMode+"=blocked_stdout")
		cmd.Stdin = inR
		cmd.Stdout = outW
		errPipe, err := cmd.StderrPipe()
		if err != nil {
			t.Fatalf("StderrPipe: %v", err)
		}

		if err := cmd.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		_ = inR.Close()
		_ = outW.Close()

		// Complete MCP initialize handshake, then request tools/list (whose
		// schemas exceed the Linux pipe buffer) without draining stdout so the
		// server's stdout write blocks until ctx cancellation interrupts it.
		initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}` + "\n"
		if _, err := inW.WriteString(initReq); err != nil {
			t.Fatalf("write initialize: %v", err)
		}
		br := bufio.NewReader(outR)
		line, err := br.ReadString('\n')
		if err != nil || !strings.Contains(line, `"id":1`) {
			t.Fatalf("read initialize response = (%q, %v)", line, err)
		}
		// Send notifications/initialized followed by several tools/list calls
		// without reading stdout so the kernel pipe buffer fills completely.
		var flood strings.Builder
		flood.WriteString(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n")
		for id := 2; id <= 8; id++ {
			fmt.Fprintf(&flood, `{"jsonrpc":"2.0","id":%d,"method":"tools/list","params":{}}`+"\n", id)
		}
		if _, err := inW.WriteString(flood.String()); err != nil {
			t.Fatalf("write tools/list flood: %v", err)
		}

		// Wait for SERVE_DONE on stderr while stdout stays completely unread.
		errCh := make(chan string, 1)
		go func() {
			var sb strings.Builder
			sc := bufio.NewScanner(errPipe)
			for sc.Scan() {
				text := sc.Text()
				sb.WriteString(text + "\n")
				if text == "SERVE_DONE" {
					errCh <- sb.String()
					return
				}
			}
			errCh <- sb.String()
		}()

		select {
		case gotErr := <-errCh:
			if !strings.Contains(gotErr, "SERVE_DONE") {
				_ = outR.Close()
				_ = cmd.Wait()
				t.Fatalf("blocked_stdout subprocess exited without SERVE_DONE:\n%s", gotErr)
			}
		case <-ctx.Done():
			_ = outR.Close()
			_ = cmd.Wait()
			t.Fatalf("blocked_stdout subprocess hung on full stdout pipe")
		}

		// Drain stdout only after SERVE_DONE so go test's final "PASS\n" line exits cleanly.
		drainDone := make(chan struct{})
		go func() {
			defer close(drainDone)
			_, _ = io.Copy(io.Discard, br)
		}()
		if err := cmd.Wait(); err != nil {
			_ = outR.Close()
			<-drainDone
			t.Fatalf("blocked_stdout subprocess failed: %v", err)
		}
		_ = outR.Close()
		<-drainDone
	})

	t.Run("socketpair_idle_cancel", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatalf("Socketpair: %v", err)
		}
		parentEnd := os.NewFile(uintptr(fds[0]), "parent-sock")
		childEnd := os.NewFile(uintptr(fds[1]), "child-sock")
		defer parentEnd.Close()
		defer childEnd.Close()

		var errBuf strings.Builder
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestServeProcessStdioHelper$")
		cmd.Env = append(os.Environ(), mcpStdioTestEnv+"=1", mcpStdioTestMode+"=socketpair_idle")
		cmd.Stdin = childEnd
		cmd.Stdout = childEnd
		cmd.Stderr = &errBuf

		if err := cmd.Run(); err != nil {
			t.Fatalf("socketpair_idle subprocess failed: %v\nstderr:\n%s", err, errBuf.String())
		}
	})
}
