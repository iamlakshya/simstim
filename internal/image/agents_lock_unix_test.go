//go:build unix

package image

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestBuildAgentsDiskObservesContextWhileWaitingForLock(t *testing.T) {
	store := &Store{Dir: t.TempDir()}
	agentsDir := store.AgentsDir()
	if err := os.MkdirAll(agentsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(agentsDir, "build.lock")
	lf, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := unix.Flock(int(lf.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Flock(int(lf.Fd()), unix.LOCK_UN) }()

	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "fake-agent")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = store.BuildAgentsDisk(ctx, []AgentSource{{
		Kind:       "fake",
		BinaryName: "fake-agent",
		BinaryPath: binPath,
	}}, AgentsDiskOptions{AllowExt4Fallback: true})
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("BuildAgentsDisk err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("BuildAgentsDisk blocked %v past 50ms deadline", elapsed)
	}
}
