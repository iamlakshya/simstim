package sdk_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/sdk"
)

type mockRPCReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func startMockServer(t *testing.T, handler func(req mockRPCReq, send func(any))) *sdk.Client {
	t.Helper()
	cToSR, cToSW := io.Pipe()
	sToCR, sToCW := io.Pipe()

	var writeMu sync.Mutex
	send := func(v any) {
		raw, err := json.Marshal(v)
		if err != nil {
			return
		}
		writeMu.Lock()
		_, _ = sToCW.Write(append(raw, '\n'))
		writeMu.Unlock()
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = sToCW.Close() }()
		sc := bufio.NewScanner(cToSR)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			var req mockRPCReq
			if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
				continue
			}
			handler(req, send)
		}
	}()

	cl, err := sdk.NewStreamClient(sToCR, cToSW, sdk.StreamOptions{})
	if err != nil {
		t.Fatalf("NewStreamClient: %v", err)
	}
	t.Cleanup(func() {
		_ = cl.Close()
		<-done
	})
	return cl
}

func TestSDKLeafImportsOnly(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, imp := range parsed.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(p, "/internal/") && !strings.HasSuffix(p, "/internal/brand") {
				t.Errorf("%s imports forbidden internal package %q", file, p)
			}
			for _, bad := range []string{"github.com/spf13/", "charm.land/", "golang.org/x/term"} {
				if strings.HasPrefix(p, bad) {
					t.Errorf("%s imports forbidden UI/CLI package %q", file, p)
				}
			}
		}
	}
}

func TestOpenMissingBinaryAndUnexpectedExitStderr(t *testing.T) {
	_, err := sdk.Open(context.Background(), sdk.Options{Binary: filepath.Join(t.TempDir(), "does-not-exist")})
	if err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("Open missing binary err = %v, want error with Try: hint", err)
	}

	if runtime.GOOS == "windows" {
		return
	}
	var mirrored bytes.Buffer
	cl, err := sdk.Open(context.Background(), sdk.Options{
		Binary: "/bin/sh",
		Args:   []string{"-c", "echo 'boom on stderr' >&2; exit 7", "--"},
		Stderr: &mirrored,
	})
	if err != nil {
		t.Fatalf("Open /bin/sh: %v", err)
	}
	_, callErr := cl.Discover(context.Background())
	if callErr == nil {
		t.Fatal("Discover succeeded despite child exit 7")
	}
	closeErr := cl.Close()
	if closeErr == nil || !strings.Contains(closeErr.Error(), "boom on stderr") || !strings.Contains(closeErr.Error(), "Try:") {
		t.Fatalf("Close err = %v, want child exit error containing stderr tail and Try: hint", closeErr)
	}
	if !strings.Contains(mirrored.String(), "boom on stderr") {
		t.Fatalf("Options.Stderr = %q, want %q", mirrored.String(), "boom on stderr")
	}
}

func TestOpenFastExitingChildNoStdoutPipeRace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh subprocess regression test")
	}
	// Regression test for the cmd.StdoutPipe() vs concurrent cmd.Wait() race:
	// when a child writes a valid JSON-RPC response and exits immediately,
	// readLoop must drain all buffered stdout bytes and never fail with
	// "file already closed".
	const iterations = 150
	for i := range iterations {
		cl, err := sdk.Open(context.Background(), sdk.Options{
			Binary: "/bin/sh",
			Args:   []string{"-c", `read line; printf '{"jsonrpc":"2.0","id":1,"result":{"v":1,"api_level":1,"api_compatible":1}}\n'; exit 0`, "--"},
		})
		if err != nil {
			t.Fatalf("iter %d: Open: %v", i, err)
		}
		disc, err := cl.Discover(context.Background())
		if err != nil {
			_ = cl.Close()
			t.Fatalf("iter %d: Discover failed on fast-exiting child: %v", i, err)
		}
		if disc.APILevel != 1 {
			_ = cl.Close()
			t.Fatalf("iter %d: APILevel = %d, want 1", i, disc.APILevel)
		}
		if err := cl.Close(); err != nil {
			t.Fatalf("iter %d: Close: %v", i, err)
		}
	}

	// Fast-crashing child writing stderr before closing stdout must preserve
	// the stderr diagnostic in the pending RPC error.
	for i := range 25 {
		cl, err := sdk.Open(context.Background(), sdk.Options{
			Binary: "/bin/sh",
			Args:   []string{"-c", `read line; echo 'fast crash detail' >&2; exit 2`, "--"},
		})
		if err != nil {
			t.Fatalf("crash iter %d: Open: %v", i, err)
		}
		_, callErr := cl.Discover(context.Background())
		if callErr == nil || !strings.Contains(callErr.Error(), "fast crash detail") {
			_ = cl.Close()
			t.Fatalf("crash iter %d: Discover err = %v, want stderr diagnostic %q", i, callErr, "fast crash detail")
		}
		_ = cl.Close()
	}
}

type readerOnly struct {
	r io.Reader
}

func (ro readerOnly) Read(p []byte) (int, error) { return ro.r.Read(p) }

func TestCloseNonCloserReaderAndGrandchildStderr(t *testing.T) {
	t.Run("non_closer_reader_bounds_close", func(t *testing.T) {
		cToSR, cToSW := io.Pipe()
		defer cToSR.Close()
		sToCR, sToCW := io.Pipe()
		defer sToCR.Close()
		defer sToCW.Close()

		cl, err := sdk.NewStreamClient(readerOnly{r: sToCR}, cToSW, sdk.StreamOptions{})
		if err != nil {
			t.Fatalf("NewStreamClient: %v", err)
		}
		done := make(chan error, 1)
		go func() { done <- cl.Close() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Close returned %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Client.Close hung on non-io.Closer reader")
		}
	})

	t.Run("close_input_hook_interrupts_reader_once", func(t *testing.T) {
		cToSR, cToSW := io.Pipe()
		defer cToSR.Close()
		sToCR, sToCW := io.Pipe()
		defer sToCW.Close()

		var hookCalls atomic.Int32
		cl, err := sdk.NewStreamClient(readerOnly{r: sToCR}, cToSW, sdk.StreamOptions{
			CloseInput: func() error {
				hookCalls.Add(1)
				return sToCR.Close()
			},
		})
		if err != nil {
			t.Fatalf("NewStreamClient: %v", err)
		}
		go func() {
			_, _ = io.WriteString(sToCW, "not-json\n")
		}()
		_, _ = cl.Discover(context.Background())
		if err := cl.Close(); err != nil {
			t.Fatalf("Close returned %v", err)
		}
		if got := hookCalls.Load(); got != 1 {
			t.Fatalf("StreamOptions.CloseInput calls = %d, want 1", got)
		}
	})

	t.Run("non_closer_reader_terminates_streams_with_err_closed", func(t *testing.T) {
		cToSR, cToSW := io.Pipe()
		sToCR, sToCW := io.Pipe()
		defer sToCR.Close()
		defer sToCW.Close()

		go func() {
			sc := bufio.NewScanner(cToSR)
			for sc.Scan() {
				var req mockRPCReq
				if json.Unmarshal(sc.Bytes(), &req) == nil && req.Method == "events.watch" {
					_, _ = io.WriteString(sToCW, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"v":1,"following":true,"subscription_id":"sub-nc"}}`+"\n")
				}
			}
		}()

		cl, err := sdk.NewStreamClient(readerOnly{r: sToCR}, cToSW, sdk.StreamOptions{})
		if err != nil {
			t.Fatalf("NewStreamClient: %v", err)
		}
		stream, err := cl.WatchEvents(context.Background(), sdk.WatchEventsOptions{})
		if err != nil {
			_ = cl.Close()
			t.Fatalf("WatchEvents: %v", err)
		}
		if err := cl.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if _, err := stream.Next(context.Background()); !errors.Is(err, sdk.ErrClosed) {
			t.Fatalf("stream.Next after Client.Close on non-closer reader = %v, want sdk.ErrClosed", err)
		}
	})

	t.Run("grandchild_holding_stderr_bounded_by_wait_delay", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX /bin/sh subprocess regression test")
		}
		cl, err := sdk.Open(context.Background(), sdk.Options{
			Binary: "/bin/sh",
			Args:   []string{"-c", "sleep 30 >&2 & exit 0", "--"},
		})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		start := time.Now()
		_ = cl.Close()
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("Close took %v despite WaitDelay, likely waited on grandchild stderr", elapsed)
		}
	})
}
