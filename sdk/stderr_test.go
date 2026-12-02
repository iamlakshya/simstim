package sdk_test

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/sdk"
)

func TestOpenUnreadStderrPipeDoesNotHangClose(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test helper")
	}
	t.Parallel()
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
