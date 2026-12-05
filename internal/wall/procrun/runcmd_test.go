package procrun

import (
	"context"
	"runtime"
	"testing"
	"time"
)

func TestRunCmdCapsOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	out, err := RunCmd(context.Background(), "/bin/sh", "-c", "dd if=/dev/zero bs=1024 count=200 2>/dev/null | tr '\\0' 'x'")
	if err != nil {
		t.Fatalf("RunCmd: %v", err)
	}
	if len(out) != defaultRunCmdOutputLimit {
		t.Fatalf("RunCmd output len = %d, want capped %d", len(out), defaultRunCmdOutputLimit)
	}
}

func TestRunCmdKillsDescendantOnCancel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell process-group test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := RunCmd(ctx, "/bin/sh", "-c", "sleep 5 & sleep 5")
	if err == nil {
		t.Fatal("RunCmd returned nil, want timeout error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("RunCmd waited %v past 150ms timeout due to background descendant", elapsed)
	}
}

func TestRunCmdIODoesNotHangOnDescendant(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell process-group test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	out := NewBoundedBuffer(1024)
	errBuf := NewBoundedBuffer(1024)
	start := time.Now()
	err := RunCmdIO(ctx, out, errBuf, "/bin/sh", "-c", "sleep 5 & sleep 5")
	if err == nil {
		t.Fatal("RunCmdIO returned nil, want timeout error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("RunCmdIO waited %v past 150ms timeout due to background descendant", elapsed)
	}
}
