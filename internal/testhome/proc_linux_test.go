//go:build linux

package testhome

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestParseProcStatState(t *testing.T) {
	cases := []struct {
		in    string
		want  byte
		valid bool
	}{
		{"1234 (sleep) S 1 1234 1234", 'S', true},
		{"1234 (my (weird) proc) Z 1 1234 1234", 'Z', true},
		{"1234 (dead) X 1 1234 1234", 'X', true},
		{"1234 (dead) x 1 1234 1234", 'x', true},
		{"malformed", 0, false},
		{"1234 (no-state)", 0, false},
	}
	for _, tc := range cases {
		got, ok := parseProcStatState([]byte(tc.in))
		if ok != tc.valid || got != tc.want {
			t.Errorf("parseProcStatState(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.valid)
		}
	}
}

func TestProcessAliveTreatsZombieAsGone(t *testing.T) {
	if !ProcessAlive(os.Getpid()) {
		t.Fatal("ProcessAlive(self) = false, want true")
	}
	if ProcessAlive(0) || ProcessAlive(-1) {
		t.Fatal("ProcessAlive(<=0) = true, want false")
	}

	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() { _ = cmd.Wait() })

	// Before cmd.Wait(), the exited child is an unreaped zombie: kill(pid, 0)
	// still succeeds, while WaitProcessGone/ProcessAlive must treat it as gone.
	if !WaitProcessGone(pid, 2*time.Second) {
		t.Fatalf("WaitProcessGone(zombie pid %d) = false, want true", pid)
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("expected unreaped zombie pid %d to still answer kill(0) with nil, got %v", pid, err)
	}
	if ProcessAlive(pid) {
		t.Fatalf("ProcessAlive(zombie pid %d) = true, want false", pid)
	}
}
