//go:build linux

package hosttest

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestIsProcessZombieParsesProcStat(t *testing.T) {
	dir := t.TempDir()
	orig := procRoot
	procRoot = dir
	t.Cleanup(func() { procRoot = orig })

	writeStat := func(pid, body string) {
		t.Helper()
		p := filepath.Join(dir, pid)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "stat"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeStat("123", "123 (foo (bar)) Z 1 2 3\n")
	writeStat("124", "124 (sleep) S 1 2 3\n")
	writeStat("125", "125 (dead) X 1 2 3\n")

	if !isProcessZombie(123) {
		t.Error("isProcessZombie(123) = false, want true for Z state with parens in comm")
	}
	if isProcessZombie(124) {
		t.Error("isProcessZombie(124) = true, want false for S state")
	}
	if !isProcessZombie(125) {
		t.Error("isProcessZombie(125) = false, want true for X state")
	}
}

func TestReapEnvChildrenReapsKilledZombie(t *testing.T) {
	root := t.TempDir()
	runDir := filepath.Join(root, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sleep", "30")
	cmd.Env = append(os.Environ(), "XDG_RUNTIME_DIR="+runDir)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		var ws syscall.WaitStatus
		_, _ = syscall.Wait4(pid, &ws, 0, nil)
	})

	reapEnvChildren(root, 30*time.Millisecond)

	// Kill(pid, 0) succeeds on an unreaped zombie; ESRCH proves Wait4 reaped it.
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("pid %d still present after reapEnvChildren (kill 0 err=%v, zombie=%v)", pid, err, isProcessZombie(pid))
	}
}
