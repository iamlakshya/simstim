//go:build unix

package sshconfig

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func killSelfForTest() {
	_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
}

func TestBoundedReadsRejectFIFOWithoutBlocking(t *testing.T) {
	home := t.TempDir()
	state := filepath.Join(home, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	keyFIFO := HostKeyPath(state)
	if err := syscall.Mkfifo(keyFIFO, 0o600); err != nil {
		t.Fatalf("Mkfifo host key: %v", err)
	}
	if _, err := EnsureHostKey(state); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("EnsureHostKey on FIFO = %v, want not a regular file", err)
	}

	_, _, _, userCfg := ConfigPaths(home)
	if err := os.MkdirAll(filepath.Dir(userCfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(userCfg, 0o600); err != nil {
		t.Fatalf("Mkfifo user config: %v", err)
	}
	if IsConfigured(home) {
		t.Fatal("IsConfigured = true on FIFO ~/.ssh/config")
	}
	if _, err := EnsureInclude(home); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("EnsureInclude on FIFO = %v, want not a regular file", err)
	}
	if _, _, err := Remove(home); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("Remove on FIFO = %v, want not a regular file", err)
	}
}
